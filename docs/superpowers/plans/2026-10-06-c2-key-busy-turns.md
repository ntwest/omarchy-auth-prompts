# C2: polkit takes turns, and nothing prompts while another program has the key — Implementation Plan (v3)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A polkit request or an ssh security-key login shows no card and takes no keyboard grab while it waits for its turn and for no other program to be using the security key (a polkit card may show for a moment until its helper is claimed and the root waiter is seen holding the key back); while it waits, a critical notification says what waits and who has the key (a click cancels it), programs outside the queue that use the key appear in `auth-turn list`, a program that takes the key while our request uses it cancels that request, and a wrong ssh PIN is reported with the tries left.

**Architecture:** The C1 turn list gains version-2 `polkit` entries (one per request, written by a per-cookie companion process, `auth-turn polkit-session`, that the polkit card starts from `beginFlow`), tombstones, links to `pkexec-queued` entries, and one `ready()` rule every reader uses. A read-only key scan (`keyuse`: `/proc/locks`, fd links, sysfs; an inotify watch on the FIDO nodes triggers it) turns outside key users into `lock`/`open`/`waiting` externals and decides ownership by process tree. A small root PAM waiter (`auth-turn-pam`, `pam_exec` directly above `pam_u2f` in `/etc/pam.d/polkit-1`) only obeys the companion's `state`; any PAM conversation event shows the card at once, so the key can never prompt behind a hidden card. The ssh gate, the watchdog and `pkexec-queued` use the same rule, the same notifier and the same names; `install.py install --system` installs the waiter through one `pkexec-queued`.

**Tech Stack:** Python 3.14 standard library only (ctypes for inotify), run as `/usr/bin/python3 -I`; bash (`pkexec-queued`); QML/JS (Quickshell 0.3.1-1.1, the Omarchy shell plugin `ntw.polkit`); pytest + pytest-xdist; ruff and basedpyright strict; linux-pam 1.7.2 `pam_exec`; polkit 127 (socket-activated helper); systemd 261.

**Spec:** `/mnt/workspace/workspaces/omarchy-auth-prompts/docs/superpowers/specs/2026-10-06-c2-key-busy-turns-design.md` (v2, binding; the controller's rulings on the plan review, listed under "Changes in v2", override it where they differ). Review summary: `2026-10-06-c2-key-busy-turns-review.md` in the same folder; full review reports (verified facts, source line references): `/mnt/workspace/workspaces/omarchy-auth-prompts/.superpowers/c2-review/{security,races,feasibility}.md`. C1 plan (format and conventions this plan follows): `docs/superpowers/plans/2026-10-05-c1-ssh-turns.md`. Plan v1 was red-teamed by three reviews: `/mnt/workspace/workspaces/omarchy-auth-prompts/.superpowers/c2-plan-review/{code,fidelity,system}.md`; v2 answered every Major and Minor (table under "Changes in v2"); a scoped re-review of v2 (`…/c2-plan-review/rereview.md`) is answered by v3 ("Changes in v3").

**Where this runs:** a NEW git worktree, `/mnt/workspace/workspaces/omarchy-auth-prompts-c2`, branch `c2-key-busy-turns`, branched from `c1-ssh-turns` at `723039a` (Task 0). Every command below runs in that worktree's root unless a step says otherwise. The C1 worktree (`omarchy-auth-prompts-c1`) and the main checkout stay untouched.

**How the code in this plan was checked:** every task's code (v2) was written, then replayed in order on a fresh scratch copy of `723039a` by applying exactly the blocks in this file; after each task `make gate` and `make test` passed with the counts given in its last step (ending at 515 pytest, 181 + 77 model tests, shell all passed), and each task's new tests were run against the previous task's tree to confirm the failures its Step 2 states. The QML was checked with `qmlformat` (syntax) and by the static wiring tests of Task 11; it runs for real only in the live shell (Tasks 17 and 18).

## Global Constraints

- **Worktree** `/mnt/workspace/workspaces/omarchy-auth-prompts-c2`, branch `c2-key-busy-turns` from `723039a` (Task 0). Nothing on the live machine changes until Task 17, which installs the user side with the user present; the root PAM waiter is installed only in Task 18.
- Runtime Python is `/usr/bin/python3 -I`, standard library only; never a bare `python3` (mise shims come first on `PATH`). Python entry points in `bin/` are thin launchers; the logic lives in `lib/`, which the gate covers (`bin/auth-turn-pam` joins ruff's `extend-include`).
- **Test mode** (`lib/settings.py`, unchanged rules from C1): on only when `OMARCHY_AUTH_PROMPTS_TEST=1` and `OMARCHY_AUTH_PROMPTS_RUNTIME` is an absolute path outside `/run/user/`. New in C2: the system files (`settings.file`: the polkit PAM file, pacman's local database, the polkit helper binary, the root that `install --system` writes under) are honoured only through test overrides; with the test flag set and no override they name a path that does not exist. New stubs: `systemctl`, `pkexec-queued`. In test mode only the test's own processes count in any scan (`busy.counts`), and the inotify watch never watches the real `/dev` (`keys.watch_paths`). `tests/conftest.py` clears every new variable before each test.
- **The root waiter reads no environment for paths** (only `PAM_SERVICE`, allowlisted to `polkit-1` and the trial's `auth-turn-trial`); its tests drive it through a `Config` in a child process. Exit 0 appears exactly once in `lib/pam_waiter.py`, in `main()`. SIGALRM keeps its default action (no `signal.signal` call in that file).
- `make gate` (ruff + basedpyright strict, `failOnWarnings`, no `# type: ignore`/`# pyright: ignore`) and `make test` (pytest `-n auto --dist loadgroup`, `node test-model.js` for both cards, `tests/test-pkexec-queued.sh`) pass before every commit. QML changes also pass `/usr/lib/qt6/bin/qmlformat polkit-dialog/PolkitAgent.qml >/dev/null` (a syntax check). QML shows text only as `Text.PlainText`.
- **Values chosen by this plan** (spec values verbatim where the spec gives them):
  - polkit limit 60 s (`polkit_limit`), ssh limit 120 s (C1's `turn_timeout`), both **total waiting time**; `pkexec-queued` keeps C1's 600 s (`PKEXEC_QUEUED_WAIT`).
  - waiting notification after 1.5 s (`notice_grace`): `omarchy-notification-send --app-name omarchy-action -p -u critical "<summary>" "<body>" --exec <release>/bin/auth-turn cancel --seq N --start <pid_start>` (the app name is what Omarchy shows in Do Not Disturb; critical only keeps it from expiring; **no `-r`**: a changed text is dismissed by token and posted again); summary `"<Authorization|SSH login> waiting · <next in line|2nd in line|…> · auth-xxxx"` (the token `auth-` + 4 hex digits is fixed per entry and is what `omarchy-shell notifications dismiss <token>` matches, also after a shell restart); a dismiss is retried until the shell answers, and a marker in `<runtime>/notices/` lets the next waiter's `sweep` finish it; `OMARCHY_PATH` and `XDG_RUNTIME_DIR` are set for the Omarchy tools; results (limit, taken, wrong PIN) through `events.event` at normal urgency, also as `omarchy-action`.
  - key scan every 0.25 s while waiting or in a turn (`key_scan`), at once on an inotify `IN_OPEN|IN_CLOSE_*` of a FIDO node; the watchdog keeps C1's 0.1 s process poll.
  - helper claim: the card is shown until the request's current helper is claimed and its root waiter is seen running; with nothing claimed within 2 s (`claim_wait`) the turn is for good; the waiter falls back (runs `pam_u2f`) if no entry lists its helper within 2 s (`Config.claim_wait`, the same number, a constant in the root module). Claims: only helpers of our agent and uid, unlisted, above the high-water mark, started after the agent's newest tombstone ended; the first claim takes the newest only; "newest" is `(start ticks, counter)` for companion and waiter alike.
  - tombstones live until their helpers are dead, at most 30 s (`tombstone_max`); a companion that asked the card to cancel writes `cancelled: true` when the flow ends (stdin EOF), at the latest after 1 s (`cancel_ack`).
  - waiter: poll 0.1 s; safety check at most 2 s; `alarm(deadline - now + 15)` (at least 1, at most 600 s; 90 s before an entry is known); at most 256 names and 4096 bytes per entry.
  - card: shown at once; hidden only while the companion says `waiting` (so it may show for a moment and then hide); input guard 400 ms (`INPUT_GUARD_MS`, then the field is cleared) every time a request's card appears, its first show included.
  - patched Quickshell = pacman version in `PATCHED_QUICKSHELL = {"0.3.1-1.1"}` **and** the running agent started after that package's `%INSTALLDATE%` **and** `/proc/<agent>/exe` not `… (deleted)`; otherwise cards never hide.
  - helper sandbox the waiter needs (`systemctl show polkit-agent-helper@0-0-0-0.service`): `ProtectHome` read-only or no (pam-u2f's drop-in), `ProtectControlGroups` yes or no, `ProtectProc` default; otherwise cards never hide and `install --system` refuses.
  - waiter: `/usr/local/lib/omarchy-auth-prompts/bin/auth-turn-pam`, PAM line `auth      [success=1 default=ignore]  pam_exec.so quiet quiet_log /usr/local/lib/omarchy-auth-prompts/bin/auth-turn-pam` directly above the one `pam_u2f` line.
  - `events.log` kinds added: `polkit-limit`, `polkit-taken`, `ssh-taken`, `ssh-wrong-pin`, `notify-failed`; `ssh-turn-timeout` keeps its name (its summary is now the C2 limit text).
  - PAM file writes: temp file, fsync, rename, fsync of `/etc/pam.d`; backups in `/var/lib/omarchy-auth-prompts/backups/`.
  - ways back: `install.py rollback` (no polkit needed); `install.py uninstall --system` (one polkit card); only when polkit itself fails, the user types `sudo /usr/bin/python3 -I /usr/local/lib/omarchy-auth-prompts/lib/system_apply.py uninstall` (the user's global rule allows asking for sudo only when pkexec fails).
- **Executors never run** `pkexec`, `pkexec-queued` against the real `pkexec`, `sudo`, `systemd-run`, `pamtester`, `ykman`, `fido2-*` against a real device, `fwupdmgr`, `ssh` to a real host or with the real `~/.ssh/config`, `omarchy-restart-shell`, `omarchy-shell` (any call), `omarchy-notification-send`, `notify-send`, `install.py` against the real `HOME`, or anything that opens `/dev/hidraw*` — except in Tasks 3 (read-only), 17 and 18, **with the user present**, each command announced with the prompt it shows, after `tools/in_flight.py` says `nothing in flight` (it matches by process name: `pkexec`, `polkit-agent-he`, the askpass), **before each step**. Never `pgrep -f` or `pkill -f`: a pattern also matches the agent's own `bash -c '…'` that mentions it; a signal goes only to a pid found by name (`tools/in_flight.py companions`) and shown first. Root commands use `pkexec-queued`, never `sudo` (the only `sudo` is the emergency line the user types, if pkexec itself fails). Live safety: no browser uses the key while a request of ours waits for a touch; the FIDO node is found from sysfs (`keys.devices()`), never by number, and computed inside every command that uses it (no shell variable survives between the agent's Bash calls); the user is never asked to type into a terminal while a card holds the keyboard; anything interactive (a prompt in a terminal) runs in a separate terminal window the user opens — the `!` prefix is not a terminal and is used for nothing interactive; every non-interactive live command the agent runs gets a timeout of at least its limit plus 60 s. Nothing is pushed without asking the user.
- Commits end with `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>` (the controller names the model per dispatch; this is the default). Stage files explicitly; never `git add -A`.

## Resolved in this plan (where the spec leaves a choice)

0. **One head at a time** (ruling 3): `ready()` lets only the first eligible entry (in place order) go, everyone else waits for it, a holder blocks all; a pkexec entry is never eligible, and a locked one never holds, while a polkit request is live. So no request can wait, directly or through others, for one that waits for it; links only order. v3: a waiting pkexec keeps its place (ssh and pkexec entries behind it are not eligible while a polkit request is live), and a lone locked pkexec's place passes to the first unlinked polkit request after it.
1. **Debounce cancels, never starts.** "Opens shorter than one scan are ignored unless they persist to the next scan" applies to cancelling (`Look.taken()`, mid-request); waiting uses what the scan sees now (`Look.busy()`), so a first sighting holds a request back for one more poll instead of letting it start on a busy key.
2. **A tombstone's helper that still holds the flock** (cancelled after `pam_u2f` started) is not "ours": it is a `lock` external named "a cancelled authorization", because the key really is busy. Otherwise listed helpers of live requests and tombstones are ours.
3. **A companion that ends without the flow ending** (SIGKILL, SIGTERM, an internal error): it leaves no tombstone (ruling 4); readers do not rewrite its entry; it is not live, its helpers are not represented (an unlisted helper for gates, "an earlier authorization" if it holds the lock), and its waiter falls back (exit 1), as the spec's Failures table says. On an error it first tells the card `turn`. Readers prune it once its helpers are gone; the next waiter sweeps its toast. Only stdin EOF (the flow really ended) leaves a tombstone.
4. The waiter reads `pid`/`pid_start` of a polkit entry too (besides `helpers`, `state`, `cancelled`, `deadline`), to see a dead companion; it ignores every other field.
5. "No companion process of our agent alive after 2 s" is implemented as "no entry lists this helper within 2 s" (the entry is how the companion shows it is alive); "an entry seen and then missing" re-reads once: a readable tombstone skips, anything else runs `pam_u2f`.
6. **When the card may hide** (ruling 2): the companion says `waiting` only if our line sits directly above `pam_u2f`, the `pam_u2f` line has `cue` (so PAM speaks before the key blinks and the card shows), no module that talks to the user runs first, the running Quickshell is the patched build, the helper's sandbox lets the waiter see the list, the request's current helper is claimed **and its root waiter is seen running under it**. Until then it says `turn` (the card shows); so a card can show for a moment and then hide. `install.py --system` refuses a `pam_u2f` line without `cue`.
7. **Helper claiming** (ruling 5): a candidate is a live `polkit-agent-he` of this uid whose unit name (`polkit-agent-helper@<n>-<cookie>-<peer pid>_<pidfd id>-<uid>.service`, systemd 261's form; the short `<n>-<pid>-<uid>` form also parses) names our Quickshell as peer; it is claimed when no entry lists it, `(start ticks, counter)` is above the high-water mark in `turns/.helpers`, and it started after the agent's newest tombstone ended; the first claim takes the newest only. The companion claims before its turn, and in its turn only for 2 s after a `restart` (wrong password); never after a cancel or EOF; stdin is read before each tick.
8. If one of its own helpers holds the flock while it says `waiting` (a waiter fallback), the companion switches to `turn`; a waiter that stops running while hidden does too.
9. **"While our request uses the key"** (polkit mid-request rule) = while one of its helpers holds the flock: the user cannot see a root helper's open fds, only its `/proc/locks` line. For ssh it is the whole watch, from the turn to the release, as the spec says.
10. **Wrong PIN:** "after a PIN answer" = the ssh asked something after its first `ssh-sk-helper` (the PIN between helper #1 and #2); the check needs the gate's `pin_retries` and `pin_plug` and the same plug-in; the notification is normal urgency, and the replug reminder is added when C1's replug memory says three wrong PINs in a row since the plug-in.
11. **`pkexec-queued` waits notify too** (it may run with no terminal, from an agent): the same critical notification after 1.5 s; a click cancels the wait (exit 130, `pkexec` never runs; documented in the repo, and Task 19 proposes the one line for the user's `~/.claude/CLAUDE.md`).
12. Limit text when the blocker is a queued request: `"<Authorization|SSH login> cancelled: <its action> kept its turn for 60 s"`; with an outside program it is the spec's `"… cancelled: Brave had your security key for 60 s"`.
13. A polkit request that continues no `pkexec-queued` entry has an empty requester (its label says what it is); links match by the program's base name (`pkexec true` ↔ `Authorize running '/usr/bin/true'`).
14. `auth-turn list --json` keeps `entries` (now by place, v1 and v2), adds `externals`, and `polkit_busy` now means "an unlisted polkit helper".
15. The polkit card gets its own generated `InstallPaths.js` (the companion command and the queue line); the repo copy is empty, so a card loaded from the repo behaves as today.
16. The watchdog writes its terminal line by opening `/proc/<ssh>/fd/2` for that one write (it never holds the terminal or a pipe open).
17. **pamtester trial:** `pamtester` is in the AUR; the user installs it (or the trial is skipped). It runs as root in a transient unit `auth-turn-trial@1-0-0-<uid>.service` with the real helper unit's sandbox (from `systemctl cat`, plus the pty and `RuntimeMaxSec=90`), against a throwaway PAM service `/etc/pam.d/auth-turn-trial` (polkit-1 plus our line); the waiter accepts that unit name only for that allowlisted service, so the trial exercises the same uid-from-cgroup path and sandbox as polkit. The user runs it in their own terminal.
18. **Notifications** (ruling 6): no `-r` ids; dismiss by token, retried until confirmed, with markers swept by the next waiter; `--app-name omarchy-action`; `OMARCHY_PATH` set.
19. **Install guards** (rulings 7, 10): every install (user side too) refuses while an `auth-turn` gate, watchdog or wait runs; `--system` also needs the running Quickshell to be the patched build and the helper sandbox the waiter relies on.

## Review Focus

The five input classes or conditions the spec implies but does not spell out, most likely to bite first; each has a test in the task that owns the code.

1. **`pkexec-queued` run without a terminal (an agent) while the key is busy** — the user must still see what waits and be able to stop it: a critical notification after 1.5 s, a click cancels (exit 130, no `pkexec`). Task 14: `tests/test_cli.py::test_wait_notifies_and_a_click_cancels`, `tests/test-pkexec-queued.sh` case 6c.
2. **A second key, or a keyboard's hidraw node, while a request waits** — every FIDO node counts, non-FIDO nodes never do, the inotify watch follows the node set. Task 6: `test_every_fido_node_counts_and_a_keyboard_never_does`; Task 2: `test_ensure_follows_the_node_set`.
3. **Hostile text in a polkit message** (newlines, bidi controls, markup) — cleaned before it is stored, escaped before it is notified. Task 4: `test_hostile_polkit_text_is_cleaned`; Task 7: `test_send_passes_critical_replace_and_click`.
4. **A D-Bus client giving up while its request waits hidden** (`systemctl` after 25 s) — an end, not a limit: the toast goes, nothing is logged or notified. Task 10: `test_a_client_giving_up_while_waiting_ends_silently`.
5. **The wall clock jumping while a request waits** (set back, or forward past the deadline) — no crash, no early cancel when set back, the limit when forward. Task 10: `test_a_clock_jump_never_breaks_the_wait`.

## Changes in v2 (answers to the plan reviews and the controller's rulings)

| Finding (review) / ruling | Change | Where |
|---|---|---|
| Ruling 1; fidelity F-1 | Two tested ways back without polkit: `install.py rollback`; the emergency `sudo … system_apply.py uninstall` from a root-owned copy; rehearsed right after `install --system` | Tasks 15, 18 (Step 3) |
| Ruling 2; fidelity F-3 | No hidden period before the claim: shown (`turn`) until the helper is claimed and its waiter runs; show-then-hide noted, estimated in Task 3, recorded in Task 18 | Tasks 9, 10, 11, 3, 18 |
| Ruling 3; code F1, F2 | One-head `ready()`; polkit never behind pkexec; option-aware `program_of`; sequence tests (waiting pkexec → ssh → D-Bus polkit, `--user`, translated/custom messages) and a randomized progress test | Task 4 |
| Ruling 4; code F3, F4, F5; system m1, m9 | stdin remainder kept and read before each tick; error/SIGTERM leave no tombstone (waiter fallback); `checking` written at the first PIN, while the ssh runs; check also when the ssh moves on | Tasks 10, 11, 13 |
| Ruling 5; code F8, F9; fidelity F-2, F-9; system m7 | One `current_key` (start, counter) for companion and waiter; claim floor at the agent's last tombstone; first claim newest only; no claim after cancel/EOF, in the turn only after `restart` | Tasks 5, 9, 10, 11 |
| Ruling 6; code F6; system m2, m3, m4 | `omarchy-action`, no `-r`, confirmed dismiss with retries, markers and `sweep`, `OMARCHY_PATH` | Tasks 7, 10, 12, 14 |
| Ruling 7; system M2; fidelity F-14 | Running agent must be the patched build (install date, exe not deleted) | Tasks 8, 10, 15 |
| Ruling 8; code F10; system M1, m5; fidelity F-5, F-7 | Trial unit gets the helper's sandbox, the pty, a run limit; user's terminal; cleanup step; `--system`/`--check`/`may_hide` verify the sandbox (pam-u2f drop-in) | Tasks 8, 15, 17 |
| Ruling 9; fidelity F-6, F-8, F-17 | Task 3 read-only with one Brave step; `pgrep` before each step; no `fwupdmgr`; Task 18 has no browser on the key while we wait for a touch; mid-request live via `fido2-token -I` in an ssh gap from a timer; node from sysfs; timeouts | Tasks 3, 18 |
| Ruling 10; fidelity F-11, F-12, F-15; code F11 | fsync'd PAM writes, backups in `/var/lib`, atomic restore; C1-process check on every install; exit 130 documented, CLAUDE.md line proposed; no push without asking | Tasks 15, 19 |
| Code F7 | inotify re-watched after a replug at the same name | Task 2 |
| Code F11 (rest) | no working-tree fallback for uninstall; missing PAM file guarded; `--check` dirs and stray files; re-setup message; real fingerprint fixture | Tasks 8, 15 |
| Code: trivial test; test reading `/etc` | removed; the entry-point test uses the trial service name | Tasks 4, 5 |
| Fidelity F-4 | `pamSpoke` (JS-tested) and static wiring tests for every PAM signal handler; live check with a paused companion | Tasks 11, 18 (Step 4) |
| Fidelity F-16, F-18 | alarm bounds tested (relative timer); unreadable scan = free; `sudo` never touched; waiter alarm | Tasks 5, 6, 15 |
| Fidelity F-19 | optional: install C1's head alone first | Task 17 (Step 6) |
| System m6 | a talking module (`pam_fprintd`) first: never hide, `--check` warns | Tasks 8, 15 |
| System m8 | polite waiter across a libfido2 1.17 close/reopen never cancels (test) | Task 10 |
| System m10, code F12 (connect behind ProxyCommand) | documented limits | Task 19 |

**Spec text to amend** (for the spec owner; the plan already follows these): a SIGKILLed or SIGTERMed companion leaves no tombstone and its waiter falls back; the unit name is `<n>-<socket cookie>-<peer pid>_<pidfd id>-<uid>`; a tombstoned helper that still holds the flock blocks as "a cancelled authorization"; libfido2 1.17 closes and reopens after winning the lock; Do Not Disturb follows the app name `omarchy-action`, not the urgency; the card shows until the helper is claimed and its waiter runs (it may show, then hide); `pkexec-queued` exit 130; an `ssh-agent`-held security key would make our own login's helper look external (not used on this machine).

## Changes in v3 (answers to the scoped re-review)

| Finding / ruling | Change | Where |
|---|---|---|
| N1 (ruling 1): `pgrep -f`/`pkill -f` matched the agent's own shell | `tools/in_flight.py` (by comm) is every live guard; `install.shell_busy` by comm; companions found by comm + argv, pid shown, then `kill` that pid; a test with a shell that only mentions the names | Tasks 2, 3, 17, 18 |
| N2 (ruling 2): the trial hung under `timeout` in a terminal; `!` is not a terminal | the user pastes `cd … && tools/pam_trial.py run` into a separate terminal window, no `timeout` (`RuntimeMaxSec=90`); the controller watches read-only and runs `cleanup` | Task 17 |
| R2 (ruling 3): claim race | a claim only when stdin has nothing unread, checked after the scan | Task 10 |
| F-1 gap (ruling 3) | Task 18 checks the root-owned emergency copy: `ls -l`, `--help` with no root (and a test does the same) | Tasks 15, 18 |
| N3 (ruling 4): the brief show took the keyboard unguarded | every appearance of a request's card is guarded (400 ms, then the field cleared); Task 3 times a real companion start (`key_survey --companion`) plus `systemctl show` | Tasks 3, 10, 11 |
| N4 (ruling 4): the tombstone floor blocked the next request's own helper | the floor is the tombstones' own helpers (start, counter), not their end time; the probe is a test | Task 9 |
| N5 (ruling 4) | a dismiss follows any attempted send; dismisses run in the background (next send waits for them); markers age out after a day, at most 20 dismisses per sweep | Tasks 7, 10 |
| N6 (ruling 4) | `$node` computed inside each command | Task 18 |
| R1 (ruling 4): pkexec fairness | a waiting pkexec keeps its place while polkit requests come and go; a lone locked pkexec's place goes to the first unlinked polkit request after it; both keep the single head (random test still passes) | Task 4 |
| Sandbox list keys | list settings accumulate across drop-ins | Task 17 |
| N7 | 2 s tolerance on the running-Quickshell start time | Task 8 |

## File Structure

| Path | Responsibility | Task |
|---|---|---|
| `lib/settings.py` | + C2 timings, `FILES`/`file()`, `systemctl` and `pkexec-queued` stubs | 1 |
| `lib/names.py` | One name table on truncated comms: `short()`, `long()`, browsers, libfido2 programs | 1 |
| `lib/ssh_args.py` | + `destination()` (the login an `ssh-sk-helper` serves) | 1 |
| `polkit-dialog/PolkitModel.js`, `ssh-askpass/plugin/AskpassModel.js` | + `FRIENDLY_NAMES`, `friendlyName()` (JS twins of `names.FRIENDLY`) | 1 |
| `lib/keywatch.py` | inotify (ctypes) on FIDO nodes: wake a scan at once | 2 |
| `lib/keys.py` | + `watch_paths()` | 2 |
| `tools/key_survey.py` | Read-only survey of key openers and scan cost (Task 3) | 2 |
| `lib/turns.py` | v1 + v2 entries, tombstones, links, owners/checking, the one-head `ready()`, `wait_turn()` with a verdict, cancel requests, helper claiming | 4, 9 |
| `lib/pam_waiter.py`, `bin/auth-turn-pam` | The root PAM waiter (installed root-owned) | 5 |
| `lib/keyuse.py` | Key users (`lock`/`open`/`waiting`), ownership by process tree, externals, unlisted helpers, debounce, helper processes | 6, 9 |
| `lib/busy.py` | `counts()` public; C1's `for_ssh`/`for_pkexec` go | 6, 14 |
| `lib/events.py` | + `record()`, `send()` (id, critical, replace, click), `dismiss()` (by token) | 7 |
| `lib/notices.py` | Wording (waiting, limit, taken, wrong PIN, terminal lines), `WaitingNotice`, `sweep` | 7 |
| `lib/pam_edit.py` | `/etc/pam.d/polkit-1` as text: preconditions, insert, remove, post-conditions | 8 |
| `lib/system_checks.py` | Patched Quickshell, helper socket/setuid, `may_hide()` | 8 |
| `lib/polkit_session.py` | The companion (`auth-turn polkit-session`) | 10 |
| `polkit-dialog/PolkitAgent.qml`, `InstallPaths.js` | Companion per cookie, visibility follows PAM, hidden while waiting, input guard, lock check while active, queue line | 11 |
| `lib/gate.py` | Ready rule, externals, terminal line, notification, click cancel, owners, C2 limit text, `pin_plug` | 12 |
| `lib/watchdog.py` | Owners, mid-request cancel, connect pauses the grace, wrong-PIN check inside the turn | 13 |
| `lib/auth_turn_cli.py` | `cancel`, `polkit-session`, `wait` (ready rule, notification, 130), `list` (places, externals) | 4, 7, 10, 14 |
| `bin/pkexec-queued` | 130 = cancelled from the notification | 14 |
| `lib/system_apply.py` | The root half of `install --system` (files, fsync'd PAM edit, trial service); also installed root-owned as the way out | 15 |
| `install.py` | `install --system [--dry-run|--check|--trial]`, `uninstall --system [--trial]`, polkit `InstallPaths.js` | 11, 15 |
| `tools/contact_sheet.py` | + polkit queue card, C2 notification and terminal text tiles | 16 |
| `tools/pam_trial.py` | The pamtester trial: the sandboxed command, cleanup, the companion stand-in, `force-turn` | 17 |
| `tools/in_flight.py` | The live steps' guard (by process name) and the companions' pids | 2 |
| `tests/test_polkit_card_wiring.py` | Static checks of the card's safety wiring | 11 |
| `tests/…` | One test file per new module; existing files extended | each |

---

### Task 0: the worktree and the baseline

**Files:** none (a new worktree `/mnt/workspace/workspaces/omarchy-auth-prompts-c2`, branch `c2-key-busy-turns`).

**Interfaces:**
- Consumes: branch `c1-ssh-turns` at `723039a` (C1 complete, including the flow-change guard).
- Produces: the worktree every later task runs in.

- [ ] **Step 1: Create the worktree from `723039a`**

```bash
cd /mnt/workspace/workspaces/omarchy-auth-prompts
git rev-parse c1-ssh-turns            # expect 723039a… ; stop and report if not
git worktree add ../omarchy-auth-prompts-c2 -b c2-key-busy-turns 723039a
cd ../omarchy-auth-prompts-c2
```

- [ ] **Step 2: Bring the C2 spec, review and this plan into the branch**

The spec and the plan were committed on `main` (the controller commits this plan there before dispatching). Take exactly those files:

```bash
git checkout main -- docs/superpowers/specs/2026-10-06-c2-key-busy-turns-design.md \
  docs/superpowers/specs/2026-10-06-c2-key-busy-turns-review.md \
  docs/superpowers/plans/2026-10-06-c2-key-busy-turns.md
git commit -q -m "C2: spec v2, its review and the implementation plan

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

If `main` does not have the plan yet, skip this step and read the spec and plan from the main checkout's absolute paths; Task 19 adds them.

- [ ] **Step 3: Baseline**

```bash
uv sync --quiet
make gate
make test
```

Expected: `All checks passed!`, `0 errors, 0 warnings, 0 notes`, `240 passed`, `148 model tests pass`, `75 askpass model tests pass`, `all passed`. Stop and report if any differ.

---

### Task 1: settings, the name table and its JS twins, the ssh destination

Everything later tasks read from `settings` (timings, system files, the two new stubs) and the one
name table. Names are display only: what counts as key use is decided from `/proc` (Task 6). comm
is cut to 15 characters, so the table matches the truncated forms (`systemd-crypten`,
`polkit-agent-he`). The JS twin lives in both card models; a pytest compares them with the Python
table through `node`, so the three never drift.

**Files:**
- Create: `lib/names.py`
- Modify: `lib/settings.py`
- Modify: `lib/ssh_args.py`
- Modify: `polkit-dialog/PolkitModel.js`
- Modify: `ssh-askpass/plugin/AskpassModel.js`
- Test (modify): `polkit-dialog/test-model.js`
- Test (modify): `ssh-askpass/plugin/test-model.js`
- Test (modify): `tests/conftest.py`
- Test (create): `tests/test_names.py`
- Test (modify): `tests/test_settings.py`

**Interfaces:**
- Consumes: C1 `settings.seconds/tool/test_flag/test_mode/runtime_dir`, `textutil.clean`.
- Produces:
  - `settings.seconds(name) -> float` for the new names `"key_scan"` (0.25), `"notice_grace"` (1.5), `"polkit_limit"` (60.0), `"claim_wait"` (2.0), `"tombstone_max"` (30.0), `"cancel_ack"` (1.0); `settings.tool("systemctl")`, `settings.tool("pkexec-queued") -> str | None`; `settings.FILES` and `settings.file(name: str) -> Path` for `"pam-polkit"`, `"pacman-local"`, `"polkit-helper"`, `"system-root"`.
  - `names.FRIENDLY: dict[str, str]`, `names.BROWSERS`, `names.SK_HELPER = "ssh-sk-helper"`, `names.POLKIT_HELPER = "polkit-agent-he"`, `names.LIBFIDO2`, `names.is_libfido2(comm: str) -> bool`, `names.short(comm: str, pid: int, *, helper_uid: int | None = None, own_uid: int | None = None, serves: str = "") -> str`, `names.long(...same...) -> str`.
  - `ssh_args.destination(argv: list[str]) -> str | None`.
  - JS (both `PolkitModel.js` and `AskpassModel.js`): `FRIENDLY_NAMES` (object), `friendlyName(comm, pid) -> string`.

- [ ] **Step 1: Write the failing tests**

Modify `polkit-dialog/test-model.js` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/polkit-dialog/test-model.js b/polkit-dialog/test-model.js
index 1b05b13..6da1c73 100644
--- a/polkit-dialog/test-model.js
+++ b/polkit-dialog/test-model.js
@@ -227,4 +227,11 @@ check(m.shouldBegin(first, second), true, "the next flow begins")
 check(m.shouldBegin(first, null), false, "no flow: nothing to begin")
 check(m.shouldBegin(null, undefined), false, "undefined flow: nothing to begin")
 
+// Friendly names (twin of lib/names.py)
+check(m.friendlyName("brave", 4120), "Brave", "browser by name")
+check(m.friendlyName("systemd-crypten", 9), "systemd-cryptenroll", "truncated comm")
+check(m.friendlyName("fido2-token", 9), "fido2-token", "fido2 tool by its own name")
+check(m.friendlyName("bitwarden", 9), "bitwarden (pid 9)", "unknown: name and pid")
+check(m.friendlyName("bitwarden"), "bitwarden", "unknown without a pid")
+
 console.log(passed + " model tests pass")
```

Modify `ssh-askpass/plugin/test-model.js` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/ssh-askpass/plugin/test-model.js b/ssh-askpass/plugin/test-model.js
index b13ce4f..2f9104b 100644
--- a/ssh-askpass/plugin/test-model.js
+++ b/ssh-askpass/plugin/test-model.js
@@ -99,4 +99,6 @@ check(m.cardMessages({keyView: false, hint: "Touch", pin: {text: "Only 3 PIN tri
 check(m.cardMessages({pin: {text: "Last try: wrong PIN erases key's logins", level: "critical"}}),
       [{text: "Last try: wrong PIN erases key's logins", level: "error"}], "last try is an error")
 check(m.cardMessages({pin: {text: "", level: "none"}, detail: "", queue: ""}), [], "nothing to say")
+check(m.friendlyName("chrome", 1), "Google Chrome", "friendly name twin")
+check(m.friendlyName("weird", 5), "weird (pid 5)", "unknown name twin")
 console.log(passed + " askpass model tests pass")
```

Modify `tests/conftest.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/tests/conftest.py b/tests/conftest.py
index a5806dc..e738031 100644
--- a/tests/conftest.py
+++ b/tests/conftest.py
@@ -35,6 +35,11 @@ TEST_VARS = (
     "OMARCHY_AUTH_TURN_TIMEOUT", "OMARCHY_AUTH_TURN_LOCK_WAIT", "OMARCHY_AUTH_TURN_POLL",
     "OMARCHY_AUTH_TURN_WAITER_POLL", "OMARCHY_AUTH_ASKPASS_REPLY",
     "OMARCHY_AUTH_ASKPASS_TOUCH_DELAY", "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE", "NOTIFY_SOCKET",
+    "OMARCHY_AUTH_PROMPTS_SYSTEMCTL", "OMARCHY_AUTH_PROMPTS_PKEXEC_QUEUED", "OMARCHY_AUTH_TURN_KEY_SCAN",
+    "OMARCHY_AUTH_TURN_NOTICE_GRACE", "OMARCHY_AUTH_TURN_POLKIT_LIMIT", "OMARCHY_AUTH_TURN_CLAIM_WAIT",
+    "OMARCHY_AUTH_TURN_TOMBSTONE_MAX", "OMARCHY_AUTH_TURN_CANCEL_ACK", "OMARCHY_AUTH_PROMPTS_PAM_FILE",
+    "OMARCHY_AUTH_PROMPTS_PACMAN_LOCAL", "OMARCHY_AUTH_PROMPTS_POLKIT_HELPER",
+    "OMARCHY_AUTH_PROMPTS_SYSTEM_ROOT",
 )
 
 
```

Create `tests/test_names.py`:

```python
"""names: friendly names on truncated comms; the JS twins in both card models match the table."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import names
import pytest
import ssh_args

REPO = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize(("comm", "short", "long"), [
    ("brave", "Brave", "Brave (brave, pid 4120)"),
    ("chrome", "Google Chrome", "Google Chrome (chrome, pid 4120)"),
    ("vivaldi-bin", "Vivaldi", "Vivaldi (vivaldi-bin, pid 4120)"),
    ("systemd-crypten", "systemd-cryptenroll", "systemd-cryptenroll (systemd-crypten, pid 4120)"),
    ("fido2-token", "fido2-token", "fido2-token (fido2-token, pid 4120)"),
    ("fido2-assert", "fido2-assert", "fido2-assert (fido2-assert, pid 4120)"),
    ("polkit-agent-he", "polkit", "polkit (polkit-agent-he, pid 4120)"),
    ("bitwarden", "bitwarden (pid 4120)", "bitwarden (pid 4120)"),
])
def test_short_and_long_names(comm: str, short: str, long: str) -> None:
    assert names.short(comm, 4120) == short
    assert names.long(comm, 4120) == long


def test_other_uid_polkit_helper_and_ssh_sk_helper() -> None:
    assert names.short("polkit-agent-he", 7, helper_uid=1001, own_uid=1000) == "polkit (uid 1001)"
    assert names.short("polkit-agent-he", 7, helper_uid=1000, own_uid=1000) == "polkit"
    assert names.short("ssh-sk-helper", 7, serves="SSH login to old-tower") == "SSH login to old-tower"
    assert names.short("ssh-sk-helper", 7) == "an SSH login (pid 7)"
    assert names.long("ssh-sk-helper", 7, serves="SSH login to old-tower") == \
        "SSH login to old-tower (ssh-sk-helper, pid 7)"


def test_control_characters_never_reach_a_name() -> None:
    assert names.short("evil\x1b[2J", 3) == "evil [2J (pid 3)"


def test_libfido2_programs() -> None:
    assert all(names.is_libfido2(c) for c in ("fido2-token", "ssh-sk-helper", "systemd-crypten", "sudo"))
    assert not any(names.is_libfido2(c) for c in ("brave", "ykman", "python3", "firefox"))


@pytest.mark.parametrize("model", ["polkit-dialog/PolkitModel.js", "ssh-askpass/plugin/AskpassModel.js"])
def test_js_twin_matches(model: str) -> None:
    node = shutil.which("node")
    assert node is not None
    script = f"process.stdout.write(JSON.stringify(require({json.dumps(str(REPO / model))}).FRIENDLY_NAMES))"
    done = subprocess.run([node, "-e", script], capture_output=True, text=True, check=True, timeout=30)
    assert json.loads(done.stdout) == names.FRIENDLY


@pytest.mark.parametrize(("argv", "dest"), [
    (["ssh", "old-tower"], "old-tower"),
    (["ssh", "-p", "22", "-o", "BatchMode=yes", "ntw@old-tower", "true"], "ntw@old-tower"),
    (["ssh", "-W", "[b]:22", "jump"], "jump"),
    (["ssh", "-tt", "host"], "host"),
    (["ssh", "-lroot", "host"], "host"),
    (["ssh", "--", "host", "cmd"], "host"),
    (["ssh", "-G"], None),
])
def test_destination(argv: list[str], dest: str | None) -> None:
    assert ssh_args.destination(argv) == dest
```

Modify `tests/test_settings.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/tests/test_settings.py b/tests/test_settings.py
index 8af116a..69e92d2 100644
--- a/tests/test_settings.py
+++ b/tests/test_settings.py
@@ -58,3 +58,25 @@ def test_leaked_overrides_are_ignored_outside_test_mode(monkeypatch: pytest.Monk
 
 def test_release_version_from_a_checkout() -> None:
     assert settings.release_version() == "dev"
+
+
+def test_new_tools_and_timings_have_defaults() -> None:
+    assert settings.seconds("notice_grace") == 1.5
+    assert settings.seconds("polkit_limit") == 60.0
+    assert settings.seconds("claim_wait") == 2.0
+    assert settings.seconds("tombstone_max") == 30.0
+    assert settings.seconds("cancel_ack") == 1.0
+    assert settings.seconds("key_scan") == 0.25
+    assert settings.tool("systemctl") is None
+    assert settings.tool("pkexec-queued") is None
+
+
+def test_system_files_only_through_test_overrides(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
+    for name in settings.FILES:
+        assert settings.file(name) == tmp_path / "rt" / f"no-such-{name}"
+    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_PAM_FILE", str(tmp_path / "polkit-1"))
+    assert settings.file("pam-polkit") == tmp_path / "polkit-1"
+    monkeypatch.delenv("OMARCHY_AUTH_PROMPTS_TEST")
+    assert settings.file("pam-polkit") == Path("/etc/pam.d/polkit-1")
+    assert settings.file("system-root") == Path("/")
+    assert settings.tool("pkexec-queued") == str(Path(settings.__file__).resolve().parent.parent / "bin/pkexec-queued")
```

- [ ] **Step 2: Run them to see them fail**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_names.py tests/test_settings.py
(cd polkit-dialog && node test-model.js); (cd ssh-askpass/plugin && node test-model.js)
```

Expected: FAIL — `ModuleNotFoundError: No module named 'names'`; the settings tests fail with `KeyError: 'key_scan'` and `AttributeError: module 'settings' has no attribute 'FILES'`; both `node` runs stop with `TypeError: m.friendlyName is not a function`.

- [ ] **Step 3: Implement**

Create `lib/names.py`:

```python
"""Display names for programs that use the security key, matched on the kernel's comm.

comm is cut to 15 characters (systemd-cryptenroll is "systemd-crypten", polkit-agent-helper-1 is
"polkit-agent-he"), so the table matches the truncated forms. Names are for display only: what
counts as key use is decided from /proc, never from a name. The JS twin is FRIENDLY_NAMES in
polkit-dialog/PolkitModel.js and ssh-askpass/plugin/AskpassModel.js (tests/test_names.py keeps
the three equal).
"""

from __future__ import annotations

from textutil import clean

FRIENDLY: dict[str, str] = {
    "brave": "Brave",
    "chrome": "Google Chrome",
    "chromium": "Chromium",
    "firefox": "Firefox",
    "msedge": "Microsoft Edge",
    "vivaldi-bin": "Vivaldi",
    "systemd-crypten": "systemd-cryptenroll",
    "ssh-keygen": "ssh-keygen",
    "ykman": "ykman",
    "polkit-agent-he": "polkit",
}
BROWSERS = frozenset({"brave", "chrome", "chromium", "firefox", "msedge", "vivaldi-bin"})
SK_HELPER = "ssh-sk-helper"
POLKIT_HELPER = "polkit-agent-he"
# libfido2 programs: with the device open and no lock they are queueing on the lock ("waiting").
LIBFIDO2 = frozenset({SK_HELPER, "ssh-keygen", "systemd-crypten", POLKIT_HELPER, "sudo", "login"})


def is_libfido2(comm: str) -> bool:
    return comm in LIBFIDO2 or comm.startswith("fido2-")


def short(comm: str, pid: int, *, helper_uid: int | None = None, own_uid: int | None = None,
          serves: str = "") -> str:
    """"Brave"; a polkit helper of another uid "polkit (uid 1001)"; an ssh-sk-helper the login it
    serves; fido2-* tools by their own name; anything else "name (pid N)"."""
    if comm == SK_HELPER:
        return serves or f"an SSH login (pid {pid})"
    if comm == POLKIT_HELPER and helper_uid is not None and helper_uid != own_uid:
        return f"polkit (uid {helper_uid})"
    if comm in FRIENDLY:
        return FRIENDLY[comm]
    if comm.startswith("fido2-"):
        return clean(comm, 15)
    return f"{clean(comm, 15)} (pid {pid})"


def long(comm: str, pid: int, *, helper_uid: int | None = None, own_uid: int | None = None,
         serves: str = "") -> str:
    """"Brave (brave, pid 4120)": the friendly name and the real one; unknown programs stay
    "name (pid N)"."""
    name = short(comm, pid, helper_uid=helper_uid, own_uid=own_uid, serves=serves)
    if name.endswith(f"(pid {pid})"):
        return name
    return f"{name} ({clean(comm, 15)}, pid {pid})"
```

Modify `lib/settings.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/lib/settings.py b/lib/settings.py
index 05575a6..9da8622 100644
--- a/lib/settings.py
+++ b/lib/settings.py
@@ -2,13 +2,16 @@
 
 Test mode is on only when OMARCHY_AUTH_PROMPTS_TEST=1 **and** OMARCHY_AUTH_PROMPTS_RUNTIME is an
 absolute path outside /run/user/. Only then are the overrides honoured: the runtime and state
-directories, the timings, the gate's registration log, and stub paths for fido2-token, the
-notifier, omarchy-shell and the shell restart. Outside test mode a leaked variable changes nothing,
-so it cannot split the queue, change timings or write to arbitrary files.
+directories, the timings, the gate's registration log, the system files read (the polkit PAM file,
+pacman's database, the polkit helper, the root `install --system` writes under), and stub paths for
+fido2-token, the notifier, omarchy-shell, the shell restart, systemctl and pkexec-queued. Outside
+test mode a leaked variable changes nothing, so it cannot split the queue, change timings or write
+to arbitrary files.
 
 Whenever OMARCHY_AUTH_PROMPTS_TEST=1 is set at all (even with a bad runtime override), the outside
 tools are used only through a stub a test names: with none, key reads return "unknown",
-notifications and shell calls are skipped. A test can never reach the real key or desktop.
+notifications and shell calls are skipped; system files then name a path that does not exist. A
+test can never reach the real key, desktop or system files.
 """
 
 from __future__ import annotations
@@ -27,6 +30,9 @@ TOOLS: dict[str, tuple[str, str]] = {
     "notify": ("/usr/share/omarchy/bin/omarchy-notification-send", "OMARCHY_AUTH_PROMPTS_NOTIFY"),
     "omarchy-shell": ("/usr/share/omarchy/bin/omarchy-shell", "OMARCHY_AUTH_PROMPTS_SHELL"),
     "restart-shell": ("/usr/share/omarchy/bin/omarchy-restart-shell", "OMARCHY_AUTH_PROMPTS_RESTART_SHELL"),
+    "systemctl": ("/usr/bin/systemctl", "OMARCHY_AUTH_PROMPTS_SYSTEMCTL"),
+    "pkexec-queued": (str(Path(__file__).resolve().parent.parent / "bin/pkexec-queued"),
+                      "OMARCHY_AUTH_PROMPTS_PKEXEC_QUEUED"),
 }
 
 # name: (production seconds, test-mode override variable)
@@ -41,6 +47,21 @@ TIMINGS: dict[str, tuple[float, str]] = {
     "touch_delay": (1.0, "OMARCHY_AUTH_ASKPASS_TOUCH_DELAY"),  # touch card held back: no flash for a doomed try
     "poll": (0.1, "OMARCHY_AUTH_TURN_POLL"),             # watchdog
     "waiter_poll": (0.25, "OMARCHY_AUTH_TURN_WAITER_POLL"),  # gate and pkexec-queued waiting
+    "key_scan": (0.25, "OMARCHY_AUTH_TURN_KEY_SCAN"),    # periodic key scan (an inotify open scans at once)
+    "notice_grace": (1.5, "OMARCHY_AUTH_TURN_NOTICE_GRACE"),  # waiting this long: notification
+    "polkit_limit": (60.0, "OMARCHY_AUTH_TURN_POLKIT_LIMIT"),  # polkit total waiting time: cancel
+    "claim_wait": (2.0, "OMARCHY_AUTH_TURN_CLAIM_WAIT"),  # companion: no helper claimed: show the card
+    "tombstone_max": (30.0, "OMARCHY_AUTH_TURN_TOMBSTONE_MAX"),  # a tombstone outlives its helpers at most this
+    "cancel_ack": (1.0, "OMARCHY_AUTH_TURN_CANCEL_ACK"),  # companion: wait for the flow to end after a cancel
+}
+
+# name: (production path, test-mode override variable). In test mode without an override the path
+# is a file in the test runtime that does not exist, so no test depends on the machine.
+FILES: dict[str, tuple[str, str]] = {
+    "pam-polkit": ("/etc/pam.d/polkit-1", "OMARCHY_AUTH_PROMPTS_PAM_FILE"),
+    "pacman-local": ("/var/lib/pacman/local", "OMARCHY_AUTH_PROMPTS_PACMAN_LOCAL"),
+    "polkit-helper": ("/usr/lib/polkit-1/polkit-agent-helper-1", "OMARCHY_AUTH_PROMPTS_POLKIT_HELPER"),
+    "system-root": ("/", "OMARCHY_AUTH_PROMPTS_SYSTEM_ROOT"),
 }
 
 
@@ -98,6 +119,17 @@ def tool(name: str) -> str | None:
     return stub if stub.startswith("/") else None
 
 
+def file(name: str) -> Path:
+    """A system file or directory this code reads (and, for system-root, install --system writes under)."""
+    production, var = FILES[name]
+    if not test_flag():
+        return Path(production)
+    value = os.environ.get(var, "") if test_mode() else ""
+    if value.startswith("/"):
+        return Path(value)
+    return runtime_dir() / f"no-such-{name}"
+
+
 def gate_log() -> Path | None:
     value = os.environ.get(GATE_LOG_VAR, "") if test_mode() else ""
     return Path(value) if value.startswith("/") else None
```

Modify `lib/ssh_args.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/lib/ssh_args.py b/lib/ssh_args.py
index b3d762e..88734b8 100644
--- a/lib/ssh_args.py
+++ b/lib/ssh_args.py
@@ -35,3 +35,24 @@ def short_circuit(argv: list[str]) -> bool:
                 break
         i += 1
     return False
+
+
+def destination(argv: list[str]) -> str | None:
+    """The destination word of an ssh command line (the first word that is not an option or an
+    option's value), or None."""
+    args = argv[1:]
+    i = 0
+    while i < len(args):
+        arg = args[i]
+        if arg == "--":
+            return args[i + 1] if i + 1 < len(args) else None
+        if not arg.startswith("-") or arg == "-":
+            return arg
+        letters = arg[1:]
+        for j, ch in enumerate(letters):
+            if ch in VALUE_OPTS:
+                if j == len(letters) - 1:
+                    i += 1  # the value is the next word
+                break
+        i += 1
+    return None
```

Modify `polkit-dialog/PolkitModel.js` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/polkit-dialog/PolkitModel.js b/polkit-dialog/PolkitModel.js
index 8d4b81b..8639b4d 100644
--- a/polkit-dialog/PolkitModel.js
+++ b/polkit-dialog/PolkitModel.js
@@ -351,8 +351,35 @@ function cardMessages(o) {
   return out
 }
 
+// Display names for programs that use the security key, by the kernel's comm (cut to 15
+// characters). Twin of lib/names.py FRIENDLY (tests/test_names.py keeps them equal).
+var FRIENDLY_NAMES = {
+  "brave": "Brave",
+  "chrome": "Google Chrome",
+  "chromium": "Chromium",
+  "firefox": "Firefox",
+  "msedge": "Microsoft Edge",
+  "vivaldi-bin": "Vivaldi",
+  "systemd-crypten": "systemd-cryptenroll",
+  "ssh-keygen": "ssh-keygen",
+  "ykman": "ykman",
+  "polkit-agent-he": "polkit"
+}
+
+// "Brave" for a known comm, fido2-* tools by their own name, anything else "name (pid N)" (or the
+// comm alone when the pid is unknown).
+function friendlyName(comm, pid) {
+  var c = String(comm || "")
+  if (Object.prototype.hasOwnProperty.call(FRIENDLY_NAMES, c)) return FRIENDLY_NAMES[c]
+  if (c.indexOf("fido2-") === 0) return c
+  var n = Number(pid)
+  return isFinite(n) && n > 0 ? c + " (pid " + n + ")" : c
+}
+
 if (typeof module !== "undefined") {
   module.exports = {
+    FRIENDLY_NAMES: FRIENDLY_NAMES,
+    friendlyName: friendlyName,
     promptLooksFingerprint: promptLooksFingerprint,
     fingerprintConfiguredFromPamConfig: fingerprintConfiguredFromPamConfig,
     securityKeyConfiguredFromPamConfig: securityKeyConfiguredFromPamConfig,
```

Modify `ssh-askpass/plugin/AskpassModel.js` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/ssh-askpass/plugin/AskpassModel.js b/ssh-askpass/plugin/AskpassModel.js
index 7666fe5..1146c7c 100644
--- a/ssh-askpass/plugin/AskpassModel.js
+++ b/ssh-askpass/plugin/AskpassModel.js
@@ -160,8 +160,35 @@ function replyPathOk(path) {
   return /^\/run\/user\/\d+\/omarchy-auth-prompts\/ssh-askpass\/r\.[0-9a-f]{12}$/.test(String(path || ""))
 }
 
+// Display names for programs that use the security key, by the kernel's comm (cut to 15
+// characters). Twin of lib/names.py FRIENDLY (tests/test_names.py keeps them equal).
+var FRIENDLY_NAMES = {
+  "brave": "Brave",
+  "chrome": "Google Chrome",
+  "chromium": "Chromium",
+  "firefox": "Firefox",
+  "msedge": "Microsoft Edge",
+  "vivaldi-bin": "Vivaldi",
+  "systemd-crypten": "systemd-cryptenroll",
+  "ssh-keygen": "ssh-keygen",
+  "ykman": "ykman",
+  "polkit-agent-he": "polkit"
+}
+
+// "Brave" for a known comm, fido2-* tools by their own name, anything else "name (pid N)" (or the
+// comm alone when the pid is unknown).
+function friendlyName(comm, pid) {
+  var c = String(comm || "")
+  if (Object.prototype.hasOwnProperty.call(FRIENDLY_NAMES, c)) return FRIENDLY_NAMES[c]
+  if (c.indexOf("fido2-") === 0) return c
+  var n = Number(pid)
+  return isFinite(n) && n > 0 ? c + " (pid " + n + ")" : c
+}
+
 if (typeof module !== "undefined" && module.exports) {
   module.exports = {
+    FRIENDLY_NAMES: FRIENDLY_NAMES,
+    friendlyName: friendlyName,
     pinNote: pinNote,
     queueEntries: queueEntries,
     nextLine: nextLine,
```

- [ ] **Step 4: Run the tests and the gate**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_names.py tests/test_settings.py
make gate
make test
```

Expected: `make gate` clean; `make test`: `262 passed`, `153 model tests pass`, `77 askpass model tests pass`, `all passed`.

- [ ] **Step 5: Commit**

```bash
git add lib/names.py lib/settings.py lib/ssh_args.py polkit-dialog/PolkitModel.js polkit-dialog/test-model.js ssh-askpass/plugin/AskpassModel.js ssh-askpass/plugin/test-model.js tests/conftest.py tests/test_names.py tests/test_settings.py
git commit -q -m "C2 task 1: timings, system files and stubs for C2; one name table with JS twins; ssh destination

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

---

### Task 2: inotify scan triggers (`keywatch`), `keys.watch_paths`, the read-only key survey, the in-flight guard

A `/proc` scan every 0.25 s misses opens shorter than one period, and walking every fd of a browser
is the main CPU cost. An inotify watch (`IN_OPEN | IN_CLOSE_*`) on each FIDO node opens no device
(the user has an ACL on the node; a watch needs only read permission) and wakes a waiting process
at once, which then scans. The kernel merges identical queued events, so the watch is a trigger,
never a counter. Python's standard library has no inotify module; `ctypes` calls libc's
`inotify_init1`/`inotify_add_watch`. Without inotify, `wait()` is a plain sleep.

`tools/key_survey.py` is the read-only instrument for Task 3: it prints who has the key open or
locked, the polkit helpers' unit names, and the cost of one scan. The `fake` fixture now also
points `fido_locks.LOCKS_PATH` at an (empty) fake `/proc/locks`, so key scans in tests read the
fake tree only.

v2: `ensure()` also compares each node's (device, inode): unplugging removes the node and its watch,
and a replug usually brings back the same name with a new inode, which is then watched again
(plan review F7).

v3 (controller ruling 1 on the re-review, N1): `tools/in_flight.py` is the guard every live step
runs: it reports `pkexec`, polkit helpers and an SSH askpass card **by process name** (comm), never
with a `pgrep -f`/`pkill -f` pattern, which also matches the agent's own `bash -c '…'` that
mentions those names; `tools/in_flight.py companions` prints the companions' pids (comm
`auth-turn` and an argv word `polkit-session`), so a live step shows a pid before it signals it.
`install.shell_busy` (the guarded shell restart) now matches by comm too. A test runs both against
a shell whose command line mentions every name: "nothing in flight".

**Files:**
- Modify: `install.py`
- Modify: `lib/keys.py`
- Create: `lib/keywatch.py`
- Create: `tools/in_flight.py`
- Create: `tools/key_survey.py`
- Test (modify): `tests/conftest.py`
- Test (create): `tests/test_in_flight.py`
- Test (create): `tests/test_key_survey.py`
- Test (modify): `tests/test_keys_args.py`
- Test (create): `tests/test_keywatch.py`

**Interfaces:**
- Consumes: `fido_locks.fido_nodes/parse_locks/openers`, `procs.scan/cgroup`, `settings.test_flag`.
- Produces:
  - `keywatch.KeyWatch(paths: Iterable[str] = ())` with `.ensure(paths)`, `.wait(timeout: float) -> bool` (True at once on an open or close), `.close()`, attributes `.fd: int` (-1 without inotify), `.paths: tuple[str, ...]`, `.nodes: tuple[tuple[int, int], ...]`, `.watched: int`; a context manager.
  - `keys.watch_paths() -> list[str]` (the FIDO nodes to watch; `[]` while the test flag is set and `fido_locks.DEV_DIR` is the real `/dev`).
  - `tools/key_survey.py`: `look() -> Look`, `Tally`, `survey(minutes)`, `probe(runs)`, CLI `[--minutes N] | --probe [--runs N]`.
  - `tests/conftest.py`: the `fake` fixture points `fido_locks.LOCKS_PATH` at `<fake>/proc/locks` (created empty); `HELPER_UNIT_CAT` (the helper unit and pam-u2f's drop-in as `systemctl cat` prints them) and `systemctl_stub(tmp_path, monkeypatch, *, active=True, protect_home="read-only") -> Path` (answers `is-active`, `show`, `cat`), used from Task 8 on.
  - `tools/in_flight.py`: `companions() -> list[procs.Proc]`, CLI `[companions]` (exit 0 and `nothing in flight` only when nothing is); `install.IN_FLIGHT_COMMS = {"pkexec", "polkit-agent-he", "omarchy-ssh-ask"}`, `install.shell_busy()` by comm.

- [ ] **Step 1: Write the failing tests**

Modify `tests/conftest.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/tests/conftest.py b/tests/conftest.py
index e738031..482eb86 100644
--- a/tests/conftest.py
+++ b/tests/conftest.py
@@ -132,5 +132,62 @@ def fake(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakeSystem:
     monkeypatch.setattr(fido_locks, "SYSFS_HIDRAW", str(system.sys_hidraw))
     monkeypatch.setattr(fido_locks, "DEV_DIR", str(system.dev))
     monkeypatch.setattr(fido_locks, "PROC", str(system.proc))
+    monkeypatch.setattr(fido_locks, "LOCKS_PATH", str(system.proc / "locks"))
+    (system.proc / "locks").write_text("")
     monkeypatch.setattr(procs, "PROC", str(system.proc))
     return system
+
+
+HELPER_UNIT_CAT = """# /usr/lib/systemd/system/polkit-agent-helper@.service
+[Unit]
+Description=Authorization Manager Agent Helper
+
+[Service]
+Type=oneshot
+DeviceAllow=/dev/null rw
+DevicePolicy=strict
+ExecStart=/usr/lib/polkit-1/polkit-agent-helper-1 --socket-activated
+SuccessExitStatus=2
+StandardInput=socket
+StandardOutput=socket
+StandardError=journal
+LimitMEMLOCK=0
+MemoryDenyWriteExecute=yes
+NoNewPrivileges=yes
+PrivateDevices=yes
+PrivateNetwork=yes
+PrivateTmp=yes
+ProtectControlGroups=yes
+ProtectHome=yes
+ProtectSystem=strict
+RestrictAddressFamilies=AF_UNIX
+SystemCallFilter=@system-service
+UMask=0077
+
+# /usr/lib/systemd/system/polkit-agent-helper@.service.d/pam-u2f.conf
+# Relax polkit-agent sandbox permissions for accessing hardware keys
+[Service]
+ProtectHome=read-only
+PrivateDevices=no
+DeviceAllow=/dev/urandom r
+DeviceAllow=char-hidraw rw
+"""
+
+
+def systemctl_stub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, active: bool = True,
+                   protect_home: str = "read-only") -> Path:
+    """A systemctl for tests: is-active for the helper socket, show for the helper's sandbox,
+    cat for its unit and drop-ins. Never the real one."""
+    cat = tmp_path / "systemctl-cat.txt"
+    cat.write_text(HELPER_UNIT_CAT)
+    script = tmp_path / "systemctl"
+    script.write_text(
+        "#!/bin/sh\n"
+        'case "$1" in\n'
+        f'  is-active) echo {"active" if active else "inactive"} ;;\n'
+        f'  show) printf "ProtectControlGroups=yes\\nProtectHome={protect_home}\\nProtectProc=default\\n" ;;\n'
+        f'  cat) cat {cat} ;;\n'
+        "esac\n")
+    script.chmod(0o755)
+    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SYSTEMCTL", str(script))
+    return script
```

Create `tests/test_in_flight.py`:

```python
"""tools/in_flight.py: the live steps' guard, by process name only (rereview N1)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

TOOL = Path(__file__).resolve().parent.parent / "tools/in_flight.py"
NAMES = "pkexec polkit-agent-helper-1 polkit-agent-he omarchy-ssh-askpass auth-turn polkit-session"


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(TOOL), *args], capture_output=True, text=True, timeout=60, check=False)


def test_a_shell_that_only_mentions_the_names_is_nothing_in_flight() -> None:
    shell = subprocess.Popen(["/usr/bin/bash", "-c", f"sleep 30 # {NAMES}"])
    try:
        done = run()
        assert (done.returncode, done.stdout) == (0, "nothing in flight\n")
        assert run("companions").stdout == ""
    finally:
        shell.kill()
        shell.wait()


def test_a_real_pkexec_and_a_companion_are_found(tmp_path: Path) -> None:
    pkexec = tmp_path / "pkexec"
    shutil.copy("/usr/bin/sleep", pkexec)
    companion = tmp_path / "auth-turn"
    companion.write_text("#!/bin/sh\nsleep 30\n")
    companion.chmod(0o755)
    children = [subprocess.Popen([str(pkexec), "30"]), subprocess.Popen([str(companion), "polkit-session"])]
    try:
        done = run()
        listed = run("companions").stdout.split()
        for _ in range(100):                                      # until both have exec'd
            if done.returncode == 1 and listed:
                break
            done = run()
            listed = run("companions").stdout.split()
        assert done.returncode == 1
        assert f"pkexec (pid {children[0].pid})" in done.stdout
        assert listed[0] == str(children[1].pid)
    finally:
        for c in children:
            c.kill()
            c.wait()
```

Create `tests/test_key_survey.py`:

```python
"""tools/key_survey.py: the pure parts, against the fake /proc and /dev tree (no key involved)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import key_survey as ks

if TYPE_CHECKING:
    from conftest import FakeSystem

FIDO = bytes([0x06, 0xD0, 0xF1, 0x09, 0x01])


def test_look_sees_locks_openers_and_helpers(fake: FakeSystem) -> None:
    node = fake.hidraw("hidraw2", FIDO)
    (fake.proc / "locks").write_text(f"1: FLOCK ADVISORY WRITE 70 {fake.lock_key(node)} 0 EOF\n")
    fake.process(70, "ssh-sk-helper", fds={"5": node})
    fake.process(71, "brave", fds={"40": node})
    fake.process(72, "polkit-agent-helper-1", start_ticks=500,
                 cgroup="0::/system.slice/x/polkit-agent-helper@41-81921-1139633_1113947-1000.service")
    seen = ks.look()
    assert seen.nodes == (str(node),)
    assert seen.locks == ((70, "ssh-sk-helper", str(node), False),)
    assert (71, "brave", str(node), False) in seen.openers
    assert (70, "ssh-sk-helper", str(node), True) in seen.openers
    assert seen.helpers == ((72, 500, "polkit-agent-helper@41-81921-1139633_1113947-1000.service"),)


def test_tally_counts_sightings_and_the_longest_stretch(fake: FakeSystem) -> None:
    node = fake.hidraw("hidraw2", FIDO)
    fake.process(71, "brave", fds={"40": node})
    tally = ks.Tally()
    tally.update(ks.look(), 0.0)
    tally.update(ks.look(), 4.0)
    (fake.proc / "71" / "fd" / "40").unlink()
    tally.update(ks.look(), 5.0)
    assert tally.summary(6.0) == {"brave": {"seen": 1.0, "longest_s": 5.0}}
```

Modify `tests/test_keys_args.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/tests/test_keys_args.py b/tests/test_keys_args.py
index bbe8051..c7ecac2 100644
--- a/tests/test_keys_args.py
+++ b/tests/test_keys_args.py
@@ -4,6 +4,7 @@ from __future__ import annotations
 
 from typing import TYPE_CHECKING
 
+import fido_locks
 import keys
 import ssh_args
 
@@ -133,3 +134,10 @@ def test_unreadable_boot_id_is_empty(fake: FakeSystem) -> None:
     identity = keys.plug_identity(str(fake.dev / "hidraw2"))
     assert identity is not None
     assert identity[1] == ":3:7"
+
+
+def test_watch_paths_never_the_real_dev_in_tests(fake: FakeSystem, monkeypatch: pytest.MonkeyPatch) -> None:
+    node = fake.hidraw("hidraw2", FIDO)
+    assert keys.watch_paths() == [str(node)]                  # the fake tree
+    monkeypatch.setattr(fido_locks, "DEV_DIR", "/dev")
+    assert keys.watch_paths() == []
```

Create `tests/test_keywatch.py`:

```python
"""keywatch: an open of a watched node wakes the waiter at once; without nodes it is a sleep."""

from __future__ import annotations

import threading
import time
from typing import TYPE_CHECKING

import keywatch

if TYPE_CHECKING:
    from pathlib import Path


def test_an_open_wakes_the_wait(tmp_path: Path) -> None:
    node = tmp_path / "hidraw2"
    node.touch()
    with keywatch.KeyWatch([str(node)]) as watch:
        assert watch.watched == 1
        assert not watch.wait(0.05)                   # nothing happened

        def opener() -> None:
            time.sleep(0.1)
            with node.open("rb"):
                pass

        thread = threading.Thread(target=opener)
        start = time.monotonic()
        thread.start()
        assert watch.wait(5.0)
        assert time.monotonic() - start < 2.0
        thread.join()
        watch.wait(0.05)                              # the close may still be queued
        assert not watch.wait(0.05)                   # drained: no stale wake-up


def test_no_nodes_is_a_plain_sleep(tmp_path: Path) -> None:
    watch = keywatch.KeyWatch([])
    start = time.monotonic()
    assert not watch.wait(0.1)
    assert time.monotonic() - start >= 0.09
    watch.ensure([str(tmp_path / "missing")])        # a node that is gone: no watch, still a sleep
    assert watch.watched == 0
    assert not watch.wait(0.01)


def test_ensure_follows_the_node_set(tmp_path: Path) -> None:
    a, b = tmp_path / "hidraw1", tmp_path / "hidraw2"
    a.touch()
    b.touch()
    watch = keywatch.KeyWatch([str(a)])
    first = watch.fd
    watch.ensure([str(a)])
    assert watch.fd == first                          # unchanged set: same watch
    watch.ensure([str(a), str(b)])
    assert watch.watched == 2
    watch.close()
    assert watch.fd == -1


def test_a_replug_at_the_same_name_is_watched_again(tmp_path: Path) -> None:
    """Plan review F7: unplugging removes the node (and its watch); the replug brings the same name."""
    node = tmp_path / "hidraw2"
    node.touch()
    watch = keywatch.KeyWatch([str(node)])
    node.unlink()
    node.touch()                                                 # a new inode, same name
    watch.ensure([str(node)])
    assert watch.watched == 1
    with node.open("rb"):
        pass
    assert watch.wait(1.0)
    watch.close()
```

- [ ] **Step 2: Run them to see them fail**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_keywatch.py tests/test_key_survey.py tests/test_keys_args.py
```

Expected: FAIL — `ModuleNotFoundError: No module named 'keywatch'` and `No module named 'key_survey'`; `AttributeError: module 'keys' has no attribute 'watch_paths'`.

- [ ] **Step 3: Implement**

Modify `install.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/install.py b/install.py
index 429401c..15db45b 100755
--- a/install.py
+++ b/install.py
@@ -662,6 +662,9 @@ def _fifo_live(fifo: Path, grace: float) -> bool:
     return fresh or procs.holds_open(fifo)
 
 
+IN_FLIGHT_COMMS = frozenset({"pkexec", "polkit-agent-he", "omarchy-ssh-ask"})
+
+
 def shell_busy() -> list[str]:
     """Live authentication prompts a shell restart would break (in test mode: only the test's)."""
     found: list[str] = []
@@ -669,8 +672,9 @@ def shell_busy() -> list[str]:
     for p in table.procs.values():
         if p.state == "Z":
             continue
-        asking = p.comm in ("pkexec", "polkit-agent-he") or any(
-            a.endswith("/omarchy-ssh-askpass") for a in procs.cmdline(p.pid)[:3])
+        # By process name (comm, 15 characters), never by a pattern on a command line, which would
+        # also match a shell that merely mentions these names (an agent's `bash -c '...'`).
+        asking = p.comm in IN_FLIGHT_COMMS
         if not asking:
             continue
         if settings.test_mode() and procs.environ_value(p.pid, settings.RUNTIME_VAR) != str(settings.runtime_dir()):
```

Modify `lib/keys.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/lib/keys.py b/lib/keys.py
index 10407ce..7632a51 100644
--- a/lib/keys.py
+++ b/lib/keys.py
@@ -38,6 +38,14 @@ def devices() -> list[str]:
     return sorted(nodes.values())
 
 
+def watch_paths() -> list[str]:
+    """The FIDO nodes to watch with inotify (keywatch); none while the test flag is set and the
+    nodes are the real /dev ones, so a test never watches the real key."""
+    if settings.test_flag() and fido_locks.DEV_DIR == "/dev":
+        return []
+    return devices()
+
+
 def token_info(device: str) -> str | None:
     tool = settings.tool("fido2-token")
     if tool is None:
```

Create `lib/keywatch.py`:

```python
"""Wake up at once when a FIDO device node is opened or closed: inotify on each node.

The watch opens no device. inotify needs only read permission on the node (the desktop user has
an ACL on the FIDO node) and reports opens by any process. It only says "look now": the /proc scan
still decides who uses the key. The kernel merges identical events that queue up back to back, so
the watch is a trigger, never a counter. Without inotify (no symbol, no permission, no node),
wait() is a plain sleep and the periodic scan carries on alone.
"""

from __future__ import annotations

import contextlib
import ctypes
import os
import select
import time
from pathlib import Path
from typing import TYPE_CHECKING, Self

if TYPE_CHECKING:
    from collections.abc import Iterable
    from types import TracebackType

IN_CLOSE_WRITE = 0x08
IN_CLOSE_NOWRITE = 0x10
IN_OPEN = 0x20
MASK = IN_OPEN | IN_CLOSE_WRITE | IN_CLOSE_NOWRITE


class KeyWatch:
    def __init__(self, paths: Iterable[str] = ()) -> None:
        self.fd: int = -1
        self.paths: tuple[str, ...] = ()
        self.nodes: tuple[tuple[int, int], ...] = ()
        self.watched: int = 0
        self.ensure(paths)

    @staticmethod
    def _identity(paths: tuple[str, ...]) -> tuple[tuple[int, int], ...]:
        found: list[tuple[int, int]] = []
        for path in paths:
            try:
                st = Path(path).stat()
            except OSError:
                found.append((0, 0))
                continue
            found.append((st.st_dev, st.st_ino))
        return tuple(found)

    def ensure(self, paths: Iterable[str]) -> None:
        """Watch exactly these nodes. A key plugged in or out changes the set; a replug at the same
        name is a new inode (the old watch died with the old node), so it is watched again."""
        wanted = tuple(sorted(paths))
        nodes = self._identity(wanted)
        if wanted == self.paths and nodes == self.nodes and self.fd >= 0:
            return
        self.close()
        self.paths = wanted
        self.nodes = nodes
        if not wanted:
            return
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            init = libc.inotify_init1
            add = libc.inotify_add_watch
        except (OSError, AttributeError):
            return
        fd = int(init(os.O_NONBLOCK | os.O_CLOEXEC))
        if fd < 0:
            return
        self.fd = fd
        for path in wanted:
            if int(add(fd, os.fsencode(path), MASK)) >= 0:
                self.watched += 1

    def wait(self, timeout: float) -> bool:
        """Sleep up to `timeout` seconds; True at once when a watched node was opened or closed."""
        timeout = max(0.0, timeout)
        if self.fd < 0 or self.watched == 0:
            time.sleep(timeout)
            return False
        ready, _, _ = select.select([self.fd], [], [], timeout)
        if not ready:
            return False
        with contextlib.suppress(OSError):
            while os.read(self.fd, 4096):
                pass
        return True

    def close(self) -> None:
        if self.fd >= 0:
            with contextlib.suppress(OSError):
                os.close(self.fd)
        self.fd = -1
        self.watched = 0

    def __enter__(self) -> Self:
        return self

    def __exit__(self, kind: type[BaseException] | None, value: BaseException | None,
                 tb: TracebackType | None) -> None:
        self.close()
```

Create `tools/in_flight.py`:

```python
#!/usr/bin/python3 -I
"""What is in flight, for the live steps' guards: never a `pgrep -f` / `pkill -f` pattern, which
also matches the shell that runs it (an agent's `bash -c '... polkit-agent-helper-1 ...'`).

    tools/in_flight.py              pkexec, polkit helpers, an SSH askpass card (by process name,
                                    install.shell_busy) or "nothing in flight"; exit 0 only then
    tools/in_flight.py companions   the running polkit companions, one "pid start" per line (by
                                    process name `auth-turn` and an argv word `polkit-session`),
                                    so a live step can show a pid before it signals exactly that pid
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent / d) for d in (".", "lib", "polkit-dialog")]

import procs  # noqa: E402
import settings  # noqa: E402

import install  # noqa: E402


def _counts(pid: int) -> bool:
    """In test mode only the test's own processes count."""
    return not settings.test_mode() or procs.environ_value(pid, settings.RUNTIME_VAR) == str(settings.runtime_dir())


def companions() -> list[procs.Proc]:
    return sorted((p for p in procs.scan().procs.values()
                   if p.comm == "auth-turn" and p.state != "Z" and "polkit-session" in procs.cmdline(p.pid)[1:]
                   and _counts(p.pid)), key=lambda p: p.pid)


def main(argv: list[str]) -> int:
    if argv == ["companions"]:
        for p in companions():
            print(f"{p.pid} {p.start}")
        return 0
    if argv:
        print(__doc__, file=sys.stderr)
        return 2
    found = install.shell_busy()
    for line in found:
        print(line)
    if not found:
        print("nothing in flight")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
```

Then `chmod +x tools/in_flight.py`.

Create `tools/key_survey.py`:

```python
#!/usr/bin/python3 -I
"""Who opens the security key, and for how long: a read-only survey for planning C2.

Watches every FIDO hidraw node with inotify (no device is opened) and, on each open or close and
once a second, reads /proc/locks, the fd links of this user's processes and the polkit helpers'
unit names. Prints one JSON line whenever what it sees changes, and a summary per program at the
end (Ctrl-C or --minutes). Nothing touches the key, PAM or polkit.

    tools/key_survey.py [--minutes N]      the survey
    tools/key_survey.py --probe [--runs N]  time a full key scan (the companion does one per poll)
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent / d) for d in ("lib", "polkit-dialog")]

import fido_locks  # noqa: E402
import procs  # noqa: E402
from keywatch import KeyWatch  # noqa: E402


@dataclass(frozen=True)
class Look:
    """One read-only look: FIDO nodes, lock holders and waiters, this user's openers, polkit helpers."""

    nodes: tuple[str, ...]
    locks: tuple[tuple[int, str, str, bool], ...]      # pid, comm, node, waiting
    openers: tuple[tuple[int, str, str, bool], ...]    # pid, comm, node, locked
    helpers: tuple[tuple[int, int, str], ...]           # pid, start ticks, unit name
    unreadable: int

    def users(self) -> set[tuple[str, int]]:
        return {(comm, pid) for pid, comm, _, _ in (*self.locks, *self.openers)}

    def as_json(self) -> dict[str, object]:
        return {"nodes": list(self.nodes),
                "locks": [{"pid": p, "comm": c, "node": n, "waiting": w} for p, c, n, w in self.locks],
                "openers": [{"pid": p, "comm": c, "node": n, "locked": k} for p, c, n, k in self.openers],
                "helpers": [{"pid": p, "start": s, "unit": u} for p, s, u in self.helpers],
                "unreadable": self.unreadable}


def look() -> Look:
    nodes, _ = fido_locks.fido_nodes()
    locks = fido_locks.parse_locks(nodes)
    locking = {(pid, path) for pid, path, _ in locks}
    openers, unreadable = fido_locks.openers(nodes, frozenset(), locking)
    table = procs.scan()
    return Look(nodes=tuple(sorted(nodes.values())),
                locks=tuple((pid, fido_locks.process_name(pid), path, waiting) for pid, path, waiting in locks),
                openers=tuple((o["pid"], o["comm"], o["hidraw"], o["locked"]) for o in openers),
                helpers=tuple((p.pid, p.start, procs.cgroup(p.pid).rsplit("/", 1)[-1])
                              for p in sorted(table.procs.values(), key=lambda q: q.pid)
                              if p.comm == "polkit-agent-he" and p.state != "Z"),
                unreadable=unreadable)


@dataclass
class Tally:
    """Per program: how often it was seen using the key, and the longest stretch."""

    first: dict[tuple[str, int], float] = field(default_factory=dict[tuple[str, int], float])
    longest: dict[str, float] = field(default_factory=dict[str, float])
    sightings: dict[str, int] = field(default_factory=dict[str, int])

    def update(self, seen: Look, now: float) -> None:
        current = seen.users()
        for key in current - set(self.first):
            self.first[key] = now
            self.sightings[key[0]] = self.sightings.get(key[0], 0) + 1
        for key in set(self.first) - current:
            began = self.first.pop(key)
            self.longest[key[0]] = max(self.longest.get(key[0], 0.0), now - began)

    def summary(self, now: float) -> dict[str, dict[str, float]]:
        for key, began in self.first.items():
            self.longest[key[0]] = max(self.longest.get(key[0], 0.0), now - began)
        return {comm: {"seen": float(self.sightings[comm]), "longest_s": round(self.longest.get(comm, 0.0), 2)}
                for comm in sorted(self.sightings)}


def survey(minutes: float) -> int:
    """Until Ctrl-C (or `minutes`): a line per change; at the end, per program, how often and how
    long, and how many opens no readable process explains (another uid's or root's: fwupd, a
    polkit helper's pam_u2f)."""
    tally = Tally()
    last: Look | None = None
    end = time.monotonic() + minutes * 60 if minutes > 0 else float("inf")
    watch = KeyWatch()
    woke = False
    unattributed = 0
    try:
        while time.monotonic() < end:
            seen = look()
            if woke and not seen.users() and not seen.helpers:
                unattributed += 1
            if seen.nodes != watch.paths:
                watch.ensure(seen.nodes)
                print(json.dumps({"watching": list(watch.paths), "watched": watch.watched}), flush=True)
            tally.update(seen, time.monotonic())
            if seen != last:
                print(json.dumps({"t": round(time.time(), 3), "woke": woke, **seen.as_json()}), flush=True)
                last = seen
            woke = watch.wait(1.0)
    except KeyboardInterrupt:
        pass
    finally:
        watch.close()
    print(json.dumps({"summary": tally.summary(time.monotonic()), "unattributed_opens": unattributed}), flush=True)
    return 0


def probe(runs: int) -> int:
    times: list[float] = []
    for _ in range(runs):
        start = time.perf_counter()
        look()
        times.append((time.perf_counter() - start) * 1000)
    print(json.dumps({"runs": runs, "min_ms": round(min(times), 1),
                      "median_ms": round(statistics.median(times), 1), "max_ms": round(max(times), 1)}))
    return 0


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="key_survey.py")
    p.add_argument("--minutes", type=float, default=0.0)
    p.add_argument("--probe", action="store_true")
    p.add_argument("--runs", type=int, default=20)
    args = p.parse_args(argv)
    if args.probe:
        return probe(max(1, int(args.runs)))
    return survey(float(args.minutes))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
```

Then `chmod +x tools/key_survey.py`.

- [ ] **Step 4: Run the tests and the gate**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_in_flight.py tests/test_key_survey.py tests/test_keys_args.py tests/test_keywatch.py
make gate
make test
```

Expected: `make gate` clean; `make test`: `271 passed`, `153 model tests pass`, `77 askpass model tests pass`, `all passed`.

- [ ] **Step 5: Commit**

```bash
git add install.py lib/keys.py lib/keywatch.py tests/conftest.py tests/test_in_flight.py tests/test_key_survey.py tests/test_keys_args.py tests/test_keywatch.py tools/in_flight.py tools/key_survey.py
git commit -q -m "C2 task 2: inotify scan triggers on FIDO nodes; read-only key survey tool

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

---

### Task 3: measure the openers and the scan cost — LIVE, with the user present (read-only survey; one step asks the user to open a WebAuthn page in Brave while nothing of ours is waiting)

**Files:**
- Modify: `machines/omarchy-main.md` (a "C2 measurements" section)
- Possibly modify (only if Step 6 says so): `lib/settings.py` and `tests/test_settings.py`; the same decision is then applied in Task 5 (`lib/pam_waiter.py`), whose file does not exist in that form yet.

**Interfaces:**
- Consumes: `tools/key_survey.py` (Task 2).
- Produces: the measured answers to the spec's "To measure while planning" 1–3, an estimate of the show-then-hide flash (controller ruling 2), and a decision on `claim_wait` that Tasks 5 and 10 apply.

Everything here is read-only for the executor: the survey reads `/proc`, `/proc/locks` and sysfs and puts an inotify watch on the FIDO node; it opens no device, and nothing here touches PAM or polkit. Only Step 4 has the user make a browser talk to the key (no touch, no PIN), at a moment when nothing of ours waits. **Before each step**, run `tools/in_flight.py` (it must print `nothing in flight`; it matches by process name — never use `pgrep -f`, which matches the agent's own shell) and tell the user that no polkit or ssh prompt will appear. `fwupdmgr` is never run (fwupd is only observed if it opens the key by itself).

- [ ] **Step 1: The scan's cost, idle and under load**

```bash
mkdir -p /tmp/claude-1000/c2-measure
tools/in_flight.py                                     # "nothing in flight": go on
tools/key_survey.py --probe --runs 50 | tee /tmp/claude-1000/c2-measure/probe-idle.json
```

Then start the load with the Bash tool's `run_in_background` (`make test`: pytest already uses every core), and while it runs (check with the tool's status, never a foreground `sleep`):

```bash
tools/key_survey.py --probe --runs 50 | tee /tmp/claude-1000/c2-measure/probe-load.json
tools/key_survey.py --companion --runs 10 | tee /tmp/claude-1000/c2-measure/companion-load.json
time systemctl show polkit-agent-helper@0-0-0-0.service -p ProtectHome -p ProtectControlGroups -p ProtectProc
```

and the same two `--companion` / `systemctl show` lines once more when the load has finished (idle). Expected: one JSON line each (`{"runs": 50, …}` and `{"companion_runs": 10, "min_ms": …, "median_ms": …, "max_ms": …}`), and the `time` of the read-only `systemctl show`. `--companion` runs this tree's real companion in test mode with a temporary runtime (nothing real is registered; its `systemctl show` is skipped in test mode, hence the separate timing): its start to first line plus the `systemctl show` time is the helper's start-to-claim time (spec measurement 3) and how long a card that must wait shows before it hides (the card shows at once, guarded against keys; ruling 2). Record the numbers.

- [ ] **Step 2: The inotify watch works on this machine's key**

`tools/in_flight.py` says `nothing in flight`, then:

```bash
timeout 5 tools/key_survey.py --minutes 0.05 | head -2
```

Expected: a first line `{"watching": ["/dev/hidrawN"], "watched": 1}` (the FIDO node of the plugged-in key, whatever its number) and one look. `watched: 0` means the user has no read access on the node (no ACL): record it; the periodic 0.25 s scan then works alone (no code change).

- [ ] **Step 3: Start the survey**

`tools/in_flight.py` says `nothing in flight`. Ask the user to keep other agent sessions from running `pkexec`, `sudo` or `ssh` to the old tower for the next 20 minutes. Start the survey with the Bash tool's `run_in_background` (20 minutes):

```bash
tools/key_survey.py --minutes 20 > /tmp/claude-1000/c2-measure/survey.jsonl
```

During the first minutes nothing is asked of the user (the background: Bitwarden, Steam or anything else they normally run, observed only).

- [ ] **Step 4: The one browser step (spec measurement 1), with the user**

`tools/in_flight.py` must say `nothing in flight` (nothing of ours waits). Then ask the user, one at a time, telling you when each starts and ends:
1. In Brave, open a site's "sign in with a security key" (for example https://webauthn.io, "Authenticate"), leave the browser's security-key window up for ~10 s **without touching the key**, then cancel it. Expected: a `brave` opener (`"locked": false`) appears with `"woke": true` and goes away at the cancel.
2. In Brave, open a page with passkey autofill (a login page with `autocomplete="webauthn"`, e.g. https://passkeys.io), click into the user-name field, and leave the tab open for 2 minutes without signing in. Expected (to confirm): no opener while only the tab is open.

- [ ] **Step 5: Read and record the results**

When the background survey has ended (the tool reports it):

```bash
grep -c '"woke": true' /tmp/claude-1000/c2-measure/survey.jsonl
tail -1 /tmp/claude-1000/c2-measure/survey.jsonl
```

For each program in `summary`: how often it was seen and its longest stretch. `unattributed_opens` counts inotify wake-ups with no readable user (root's or another uid's openers): those are what the root waiter's safety check (Task 5) exists for. Add to `machines/omarchy-main.md` a section:

```markdown
## C2 measurements (2026-10-06, read-only)

- Scan cost (`tools/key_survey.py --probe`, 50 runs): idle median <x> ms (max <y>), under `make test` median <x> ms (max <y>); one cold start + scan <t> s. Helper start-to-claim, and the show-then-hide flash of a card that must wait, ≈ <sum>.
- inotify on the FIDO node: watched <1|0>.
- Brave's WebAuthn window: opener `brave`, unlocked, for exactly the window's lifetime (<n> s).
- Passkey autofill in Brave: <held the key open | did not>.
- Background (observed only): <programs seen>; unattributed opens: <N> in <M> min.
```

The file is pushed later only if the user agrees (Task 19); it names programs the user runs.

- [ ] **Step 6: Decide (apply in the later tasks, record here)**

- **A browser holds the key open while only a page is open** (passkey autofill) for more than ~10 s: stop and report to the controller before Task 4. Such a browser would hold back every login and polkit request (its open is `open`, which blocks); the spec has to decide, this plan does not.
- **Start-to-claim under load** (Step 1's `--companion` median under load plus `systemctl show`) above 1.0 s: raise the claim wait to 3.0 s everywhere it is pinned — `TIMINGS["claim_wait"]` in `lib/settings.py` and its assertion in `tests/test_settings.py::test_new_tools_and_timings_have_defaults` (now), and `Config.claim_wait` in `lib/pam_waiter.py` (Task 5). Below 1.0 s: keep 2.0 s. Either way, record the expected flash; if it is above about 0.5 s, tell the controller (the ruling keeps show-then-hide only for a claim that really arrives after the first show).
- **Unattributed opens** more than about one an hour: note it (each delays a turn by at most the 2 s safety check); no change.
- `watched: 0`: note it; no change.

- [ ] **Step 7: Commit**

```bash
git add machines/omarchy-main.md
git commit -q -m "C2 measurements: key openers on a normal day, scan cost, inotify on the key

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

If Step 6 changed `claim_wait`, add `lib/settings.py` and `tests/test_settings.py` to this commit.

---

### Task 4: the turn list v2: polkit entries, tombstones, links, owners and checking, one ready rule

The heart of C2. `ssh` and `pkexec` entries stay version 1 (C1's validator accepts extra keys, so a
C1 process still running reads them) and gain optional `owners`, `checking`, `pin_plug`, `token`
and `cancel_requested`. `polkit` entries are version 2 (C1 ignores them). A polkit entry lives
while its companion lives; afterwards it is a tombstone (`state: "done"` or `cancelled: true`) that
never blocks anyone and stays until its helpers are dead (at most `tombstone_max`). An ssh entry
whose ssh has ended stays alive while `checking` and an owner lives (the wrong-PIN check inside
the turn, Task 13).

`ready()` is the one rule, built so that it **cannot cycle** (controller ruling 3; plan review F1,
F2): there is only ever one head. An entry that holds its turn (`active`, `locked`, `turn`) blocks
everyone else — except a locked `pkexec` entry while a polkit request is live (its key use happens
only through that request's flow, or one queued behind it). Otherwise the head is the first
*eligible* entry in place order (a linked polkit request takes its pkexec entry's place, then the
ticket); a `pkexec` entry is not eligible while a polkit request is live. Everyone else waits for
the head; the head goes when no outside program holds or opens the key and, for ssh and pkexec, no
unlisted polkit helper runs. v3 (re-review R1): a waiting `pkexec` entry keeps its place while a
polkit request is live — ssh and pkexec entries behind it are not eligible either, only polkit
requests are — and while exactly one pkexec entry is locked and no polkit request links it, the
first unlinked polkit request after it takes its place (`places()`). Both keep the single head. Since every wait points at the single head (or at a holder, who waits
for nothing in the queue), no request can wait, directly or through others, for one that waits for
it, and a polkit request never waits behind a pkexec-queued entry, linked or not. Links still order
(review B1(a)) and carry the requester, but nothing depends on them matching:
`pkexec --user root …`, translated or custom messages simply do not link. A randomized test checks
progress, mutual exclusion and acyclicity over 3000 random queues.

`wait_turn()` takes that rule as a `verdict` callback and reports every poll to
`on_wait(verdict, waited)`; it returns `"cancelled"` when `auth-turn cancel` marked the entry.

This task also adapts the two C1 callers of `wait_turn` (the gate and `auth-turn wait`) to the new
signature, keeping C1's busy checks for now (`busy.for_ssh`/`busy.for_pkexec` passed as
`helpers`); Tasks 12 and 14 replace them with the key scan.

**Files:**
- Modify: `lib/auth_turn_cli.py`
- Modify: `lib/gate.py`
- Modify: `lib/turns.py`
- Test (modify): `tests/test_turns.py`
- Test (create): `tests/test_turns_v2.py`

**Interfaces:**
- Consumes: C1 `turns` (lock, counter, safe reads), `procs.alive/stat`, `settings.seconds("tombstone_max")`, `textutil.clean`.
- Produces (all in `turns`):
  - Types: `Kind`, `State`, `PolkitState = Literal["waiting", "turn", "done"]`, `Outcome = Literal["turn", "timeout", "gone", "cancelled"]`; `Entry` (v1, NotRequired `pin_retries`, `pin_plug: str`, `owners: list[list[int]]`, `checking: bool`, `token: str`, `cancel_requested: bool`); `PolkitEntry` (`v`=2, `seq`, `kind`="polkit", `state`, `label`, `requester`, `pid`, `pid_start`, `agent: list[int]`, `links: int | None`, `helpers: list[list[int]]` as `[pid, start, counter]`, `since: float`, `deadline: float`, `cancelled: bool`, `token: str`, NotRequired `ended: float`, `cancel_requested: bool`); `AnyEntry = Entry | PolkitEntry`; `KeyBusy(name: str, long_name: str, browser: bool = False)`; `Verdict(ready: bool, place: int, ahead: AnyEntry | None = None, busy: KeyBusy | None = None)`.
  - Functions: `read_entry(path) -> AnyEntry | None`, `is_tombstone(e: PolkitEntry) -> bool`, `has_turn(e) -> bool`, `place_key(e) -> tuple[int, int]`, `program_of(label: str) -> str | None` (skips pkexec's own options), `holds(e, polkit_live: bool) -> bool`, `places(live) -> dict[int, tuple[int, int]]` (place in line by seq, with the lone-locked-pkexec heir), `ready(me, live, busy=(), helpers=()) -> Verdict`, `wait_turn(tl, seq, *, timeout, verdict=ready, poll=None, clock=time.monotonic, sleep=time.sleep, on_wait: Callable[[Verdict, float], None] | None = None) -> Outcome`.
  - `TurnList`: `register(kind, pid, label, requester) -> Entry`; `register_polkit(pid, label, requester, *, agent: tuple[int, int], token: str, limit: float, now: float | None = None) -> PolkitEntry`; `update(seq, *, state=None, pin_retries=None, pin_plug=None, checking=None, token=None, add_owner: tuple[int, int] | None = None) -> bool`; `update_polkit(seq, *, state=None, cancelled=None, ended=None) -> PolkitEntry | None`; `request_cancel(seq: int, start: int) -> bool`; `get(seq) -> AnyEntry | None`; `remove(seq)`; `is_alive(e) -> bool`; `live() -> list[AnyEntry]` (prunes); `entries() -> list[AnyEntry]` (all readable, tombstones too); `snapshot() -> list[AnyEntry]`; `find_pid(pid, start)`.

- [ ] **Step 1: Write the failing tests**

Modify `tests/test_turns.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/tests/test_turns.py b/tests/test_turns.py
index aa3f8ca..b7e1367 100644
--- a/tests/test_turns.py
+++ b/tests/test_turns.py
@@ -24,12 +24,7 @@ def me() -> int:
     return os.getpid()
 
 
-def never_busy() -> bool:
-    return False
-
-
-def always_busy() -> bool:
-    return True
+BRAVE = turns.KeyBusy("Brave", "Brave (brave, pid 4120)", browser=True)
 
 
 def test_default_root_is_the_test_runtime(tmp_path: Path) -> None:
@@ -157,6 +152,10 @@ def test_concurrent_registration_keeps_unique_increasing_seqs(tmp_path: Path) ->
     assert seqs == list(range(seqs[0], seqs[0] + 20))
 
 
+def busy_verdict(me: turns.AnyEntry, live: list[turns.AnyEntry]) -> turns.Verdict:
+    return turns.ready(me, live, busy=[BRAVE])
+
+
 def test_wait_turn_goes_when_first_and_not_busy(tmp_path: Path) -> None:
     tl = turns.TurnList(tmp_path / "q")
     a = tl.register("ssh", me(), "a", "y")
@@ -166,19 +165,19 @@ def test_wait_turn_goes_when_first_and_not_busy(tmp_path: Path) -> None:
     def sleep(_: float) -> None:
         tl.remove(a["seq"])
 
-    def on_wait(ahead: turns.Entry | None) -> None:
-        seen.append(ahead["label"] if ahead else "busy")
+    def on_wait(v: turns.Verdict, waited: float) -> None:
+        seen.append(v.ahead["label"] if v.ahead else "busy")
 
-    assert turns.wait_turn(tl, b["seq"], timeout=5, busy=never_busy, sleep=sleep, on_wait=on_wait) == "turn"
+    assert turns.wait_turn(tl, b["seq"], timeout=5, sleep=sleep, on_wait=on_wait) == "turn"
     assert seen == ["a"]
     assert tl.live()[0]["state"] == "active"
 
 
-def test_wait_turn_times_out_and_respects_busy(tmp_path: Path) -> None:
+def test_wait_turn_times_out_and_names_what_is_busy(tmp_path: Path) -> None:
     tl = turns.TurnList(tmp_path / "q")
     a = tl.register("ssh", me(), "a", "y")
     t = [0.0]
-    seen: list[turns.Entry | None] = []
+    seen: list[tuple[str, float]] = []
 
     def clock() -> float:
         return t[0]
@@ -186,10 +185,13 @@ def test_wait_turn_times_out_and_respects_busy(tmp_path: Path) -> None:
     def sleep(dt: float) -> None:
         t[0] += dt
 
-    outcome = turns.wait_turn(tl, a["seq"], timeout=1, busy=always_busy, clock=clock, sleep=sleep,
-                              poll=0.25, on_wait=seen.append)
+    def on_wait(v: turns.Verdict, waited: float) -> None:
+        seen.append((v.busy.name if v.busy else "?", waited))
+
+    outcome = turns.wait_turn(tl, a["seq"], timeout=1, verdict=busy_verdict, clock=clock, sleep=sleep,
+                              poll=0.25, on_wait=on_wait)
     assert outcome == "timeout"
-    assert seen == [None]                        # busy without an entry ahead
+    assert seen == [("Brave", 0.0), ("Brave", 0.25), ("Brave", 0.5), ("Brave", 0.75), ("Brave", 1.0)]
     assert t[0] == 1.0
 
 
@@ -197,18 +199,28 @@ def test_wait_turn_gone_when_entry_removed(tmp_path: Path) -> None:
     tl = turns.TurnList(tmp_path / "q")
     a = tl.register("ssh", me(), "a", "y")
     tl.remove(a["seq"])
-    assert turns.wait_turn(tl, a["seq"], timeout=1, busy=never_busy) == "gone"
+    assert turns.wait_turn(tl, a["seq"], timeout=1) == "gone"
 
 
-def test_wait_turn_gone_when_busy_removes_entry(tmp_path: Path) -> None:
+def test_wait_turn_gone_when_the_verdict_removes_the_entry(tmp_path: Path) -> None:
     tl = turns.TurnList(tmp_path / "q")
     seq = tl.register("ssh", me(), "a", "y")["seq"]
 
-    def remove_on_busy() -> bool:
+    def remove_then_ready(me_: turns.AnyEntry, live: list[turns.AnyEntry]) -> turns.Verdict:
         tl.remove(seq)
-        return False
+        return turns.ready(me_, live)
 
-    assert turns.wait_turn(tl, seq, timeout=1, busy=remove_on_busy) == "gone"
+    assert turns.wait_turn(tl, seq, timeout=1, verdict=remove_then_ready) == "gone"
+
+
+def test_wait_turn_cancelled_by_request(tmp_path: Path) -> None:
+    tl = turns.TurnList(tmp_path / "q")
+    a = tl.register("ssh", me(), "a", "y")
+
+    def sleep(_: float) -> None:
+        assert tl.request_cancel(a["seq"], a["pid_start"])
+
+    assert turns.wait_turn(tl, a["seq"], timeout=5, verdict=busy_verdict, sleep=sleep) == "cancelled"
 
 
 def test_register_tolerates_fifo_at_seq(tmp_path: Path) -> None:
```

Create `tests/test_turns_v2.py`:

```python
"""turns, C2: polkit entries (v2), tombstones, links, owners and checking, and the ready rule."""

from __future__ import annotations

import json
import os
import random
import subprocess
import time
from typing import TYPE_CHECKING, cast

import pytest
import turns

if TYPE_CHECKING:
    from pathlib import Path

    from conftest import FakeSystem

BRAVE = turns.KeyBusy("Brave", "Brave (brave, pid 4120)", browser=True)
HELPER = turns.KeyBusy("polkit", "polkit (polkit-agent-he, pid 70)")


def me() -> int:
    return os.getpid()


def c1_valid(data: object) -> bool:
    """C1's validator (lib/turns.py at 723039a), verbatim in effect: a C1 process still running reads
    the list with it."""
    if not isinstance(data, dict):
        return False
    d = cast("dict[str, object]", data)
    if any(type(d.get(k)) is not int for k in ("v", "seq", "pid", "pid_start")):
        return False
    if d.get("kind") not in ("ssh", "pkexec") or d.get("state") not in ("waiting", "active", "locked"):
        return False
    if not isinstance(d.get("label"), str) or not isinstance(d.get("requester"), str):
        return False
    if "pin_retries" in d and type(d["pin_retries"]) is not int:
        return False
    return d["v"] == 1


def polkit(tl: turns.TurnList, label: str = "Authorize running '/usr/bin/true'", *,
           pid: int | None = None, limit: float = 60.0) -> turns.PolkitEntry:
    return tl.register_polkit(pid or me(), label, "unknown", agent=(1, 1), token="auth-0001", limit=limit)


def test_v1_entries_with_new_fields_stay_readable_by_c1(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    e = tl.register("ssh", me(), "root@h", "x")
    assert tl.update(e["seq"], pin_retries=8, pin_plug="boot:1:7", checking=False, token="auth-a1b2",
                     add_owner=(me(), 5))
    data = json.loads((tl.dir / f"{e['seq']}.json").read_text())
    assert c1_valid(data)
    assert data["owners"] == [[me(), 5]]
    tl.update(e["seq"], add_owner=(me(), 5))                    # owners are a set
    assert json.loads((tl.dir / f"{e['seq']}.json").read_text())["owners"] == [[me(), 5]]


def test_polkit_entries_are_v2_and_invisible_to_c1(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    p = polkit(tl)
    data = json.loads((tl.dir / f"{p['seq']}.json").read_text())
    assert (data["v"], data["kind"], data["state"], data["helpers"], data["links"]) == (2, "polkit", "waiting", [], None)
    assert data["deadline"] == pytest.approx(data["since"] + 60.0)
    assert not c1_valid(data)
    assert [e["seq"] for e in tl.live()] == [p["seq"]]


@pytest.mark.parametrize("change", [
    {"helpers": [[1, 2]]}, {"helpers": "x"}, {"agent": [1]}, {"links": "8"}, {"cancelled": 0},
    {"state": "active"}, {"since": "now"}, {"v": 1}, {"token": 7}, {"ended": "x"},
])
def test_malformed_polkit_entries_are_ignored(tmp_path: Path, change: dict[str, object]) -> None:
    tl = turns.TurnList(tmp_path / "q")
    p = polkit(tl)
    path = tl.dir / f"{p['seq']}.json"
    path.write_text(json.dumps({**json.loads(path.read_text()), **change}))
    assert turns.read_entry(path) is None


def test_malformed_owners_are_ignored(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    e = tl.register("ssh", me(), "x", "y")
    path = tl.dir / f"{e['seq']}.json"
    path.write_text(json.dumps({**json.loads(path.read_text()), "owners": [[1, "2"]]}))
    assert turns.read_entry(path) is None


def test_tombstone_never_live_and_kept_while_a_helper_lives(fake: FakeSystem, tmp_path: Path) -> None:
    fake.process(me(), "auth-turn", start_ticks=50)
    fake.process(70, "polkit-agent-he", start_ticks=60)
    tl = turns.TurnList(tmp_path / "q")
    p = polkit(tl)
    path = tl.dir / f"{p['seq']}.json"
    data = json.loads(path.read_text())
    data["helpers"] = [[70, 60, 41]]
    path.write_text(json.dumps(data))
    tl.update_polkit(p["seq"], cancelled=True, ended=time.time())
    assert tl.live() == []                                     # a tombstone blocks nobody
    assert path.exists()                                       # but stays while its helper lives
    assert [e["seq"] for e in tl.entries()] == [p["seq"]]
    (fake.proc / "70" / "stat").unlink()                       # the helper is gone
    assert tl.live() == []
    assert not path.exists()


def test_tombstone_dropped_after_the_maximum(fake: FakeSystem, tmp_path: Path,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    fake.process(me(), "auth-turn", start_ticks=50)
    fake.process(70, "polkit-agent-he", start_ticks=60)
    tl = turns.TurnList(tmp_path / "q")
    p = polkit(tl)
    path = tl.dir / f"{p['seq']}.json"
    path.write_text(json.dumps({**json.loads(path.read_text()), "helpers": [[70, 60, 41]]}))
    tl.update_polkit(p["seq"], state="done", ended=time.time() - 31)
    tl.live()
    assert not path.exists()


def test_dead_companion_is_not_live(fake: FakeSystem, tmp_path: Path) -> None:
    fake.process(me(), "auth-turn", start_ticks=50)
    tl = turns.TurnList(tmp_path / "q")
    p = polkit(tl)
    (fake.proc / str(me()) / "stat").unlink()                  # SIGKILL: no tombstone written
    assert tl.live() == []
    assert not (tl.dir / f"{p['seq']}.json").exists()          # no helper listed: pruned at once


def test_checking_keeps_an_ssh_entry_alive_through_its_owner(fake: FakeSystem, tmp_path: Path) -> None:
    fake.process(902, "ssh", start_ticks=777)
    fake.process(950, "auth-turn", start_ticks=800)            # the watchdog
    tl = turns.TurnList(tmp_path / "q")
    e = tl.register("ssh", 902, "root@h", "x")
    tl.update(e["seq"], state="active", add_owner=(950, 800))
    (fake.proc / "902" / "stat").unlink()                      # ssh ended, no check running
    assert tl.live() == []
    fake.process(902, "ssh", start_ticks=777)
    e = tl.register("ssh", 902, "root@h", "x")
    tl.update(e["seq"], state="active", add_owner=(950, 800), checking=True)
    (fake.proc / "902" / "stat").unlink()
    assert [x["seq"] for x in tl.live()] == [e["seq"]]         # the check holds the turn
    (fake.proc / "950" / "stat").unlink()
    assert tl.live() == []


def test_link_to_a_locked_pkexec_entry_for_the_same_program(fake: FakeSystem, tmp_path: Path) -> None:
    import fcntl

    fake.process(me(), "auth-turn", start_ticks=50)
    tl = turns.TurnList(tmp_path / "q")
    other = tl.register("pkexec", me(), "pkexec /usr/bin/false", "bash (pid 1)")
    mine = tl.register("pkexec", me(), "pkexec true now", "bash (pid 9120) in foot")
    for e in (other, mine):
        tl.update(e["seq"], state="locked")
    fd = os.open(tl.pkexec_lock, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    key = fake.lock_key(tl.pkexec_lock)
    (fake.proc / "locks").write_text(f"1: FLOCK ADVISORY WRITE {me()} {key} 0 EOF\n")
    try:
        p = polkit(tl, "Authorize running '/usr/bin/true now'")
        assert (p["links"], p["requester"]) == (mine["seq"], "bash (pid 9120) in foot")
        again = polkit(tl, "Authorize running '/usr/bin/true now'")
        assert again["links"] is None                          # one request per pkexec entry
        unrelated = polkit(tl, "Authentication is needed to mount the disk")
        assert unrelated["links"] is None
    finally:
        os.close(fd)


@pytest.mark.parametrize(("label", "program"), [
    ("pkexec /usr/bin/true a b", "true"), ("pkexec true", "true"),
    ("Authorize running '/usr/bin/true a'", "true"), ("Authorize running 'x'", "x"),
    ("Authentication is needed to mount", None), ("root@h", None),
])
def test_program_of(label: str, program: str | None) -> None:
    assert turns.program_of(label) == program


def test_request_cancel_only_while_waiting_and_by_start_time(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    e = tl.register("ssh", me(), "root@h", "x")
    assert not tl.request_cancel(e["seq"], e["pid_start"] + 1)   # a stale click: another process
    assert tl.request_cancel(e["seq"], e["pid_start"])
    assert tl.get(e["seq"]) is not None
    f = tl.register("ssh", me(), "root@h", "x")
    tl.update(f["seq"], state="active")
    assert not tl.request_cancel(f["seq"], f["pid_start"])      # it has its turn: too late
    p = polkit(tl)
    assert tl.request_cancel(p["seq"], p["pid_start"])
    tl.update_polkit(p["seq"], cancelled=True)
    assert not tl.request_cancel(p["seq"], p["pid_start"])      # a tombstone
    assert not tl.request_cancel(999, 1)


# ---- the ready rule ------------------------------------------------------------------------

def ssh(seq: int, state: turns.State = "waiting") -> turns.Entry:
    return {"v": 1, "seq": seq, "kind": "ssh", "state": state, "label": f"ssh{seq}", "requester": "r",
            "pid": seq, "pid_start": 1}


def pkexec(seq: int, state: turns.State = "waiting") -> turns.Entry:
    return {"v": 1, "seq": seq, "kind": "pkexec", "state": state, "label": f"pkexec p{seq}",
            "requester": "r", "pid": seq, "pid_start": 1}


def pk(seq: int, state: turns.PolkitState = "waiting", links: int | None = None) -> turns.PolkitEntry:
    return {"v": 2, "seq": seq, "kind": "polkit", "state": state, "label": f"polkit{seq}",
            "requester": "r", "pid": seq, "pid_start": 1, "agent": [1, 1], "links": links,
            "helpers": [], "since": 0.0, "deadline": 60.0, "cancelled": False, "token": "t"}


def ahead_label(v: turns.Verdict) -> str:
    return v.ahead["label"] if v.ahead else (v.busy.name if v.busy else "")


def test_first_in_line_with_a_free_key_is_ready() -> None:
    a, b = ssh(1), ssh(2)
    assert turns.ready(a, [a, b]) == turns.Verdict(ready=True, place=1)
    v = turns.ready(b, [a, b])
    assert (v.ready, v.place, ahead_label(v)) == (False, 2, "ssh1")


def test_lock_or_open_externals_hold_everyone_back() -> None:
    a = ssh(1)
    v = turns.ready(a, [a], busy=[BRAVE])
    assert (v.ready, v.place, v.busy) == (False, 1, BRAVE)       # "next in line", blocked by Brave


def test_an_entry_holding_its_turn_blocks_whatever_its_place() -> None:
    late_active = ssh(5, "active")
    early = pk(3)
    assert ahead_label(turns.ready(early, [early, late_active])) == "ssh5"


def test_unlisted_polkit_helpers_hold_back_ssh_and_pkexec_only() -> None:
    s, x, p = ssh(1), pkexec(2), pk(3)
    assert turns.ready(s, [s], helpers=[HELPER]).busy == HELPER
    assert turns.ready(x, [x], helpers=[HELPER]).busy == HELPER
    assert turns.ready(p, [p], helpers=[HELPER]).ready


def test_pkexec_then_ssh_then_polkit_does_not_deadlock() -> None:
    """Review B1(a): pkexec-queued P takes its turn (locked), ssh S queues, then P's polkit request
    U registers linking P. U takes P's place, ahead of S."""
    p, s = pkexec(5, "locked"), ssh(6)
    assert ahead_label(turns.ready(s, [p, s])) == "pkexec p5"
    u = pk(7, links=5)
    live = [p, s, u]
    vu = turns.ready(u, live)
    assert (vu.ready, vu.place) == (True, 1)                      # never waits for pkexec
    assert ahead_label(turns.ready(s, live)) == "polkit7"         # the head, not the pkexec it continues
    p_done = [s, pk(7, "turn", links=5)]                          # pkexec's command started
    assert ahead_label(turns.ready(s, p_done)) == "polkit7"
    assert turns.ready(s, [s]).ready                              # polkit request over


def test_dbus_request_and_a_waiting_pkexec_do_not_deadlock() -> None:
    """Review B1(b): pkexec P2 waits (ticket 5), a D-Bus request U arrives (ticket 6)."""
    p2, u = pkexec(5), pk(6)
    assert turns.ready(u, [p2, u]).ready                          # U never waits for a pkexec
    assert ahead_label(turns.ready(p2, [p2, u])) == "polkit6"     # P2 waits while U lives
    assert turns.ready(p2, [p2]).ready


def test_a_polkit_entry_waits_for_an_earlier_ssh_and_counts_only_blockers() -> None:
    s, x, u = ssh(4), pkexec(5), pk(6)
    v = turns.ready(u, [s, x, u])
    assert (v.ready, v.place, ahead_label(v)) == (False, 2, "ssh4")   # pkexec 5 is not counted


def test_ssh_between_link_and_polkit_waits_behind_the_polkit() -> None:
    s, u = ssh(6), pk(7, links=5)
    v = turns.ready(s, [s, u])
    assert (v.ready, v.place, ahead_label(v)) == (False, 2, "polkit7")


def test_waiting_pkexec_then_ssh_then_dbus_polkit_does_not_deadlock() -> None:
    """Plan review F1: pkexec-queued P waits (ticket 5), an ssh S (6), a D-Bus request U (7)."""
    p, s, u = pkexec(5), ssh(6), pk(7)
    live = [p, s, u]
    assert turns.ready(u, live).ready                             # P cannot start while U lives ...
    assert ahead_label(turns.ready(p, live)) == "polkit7"
    assert ahead_label(turns.ready(s, live)) == "polkit7"         # ... and S keeps behind P (rereview R1)
    assert turns.ready(p, [p, s]).ready                           # U done: P first, in its place
    assert ahead_label(turns.ready(s, [p, s])) == "pkexec p5"


def test_a_waiting_pkexec_keeps_its_place_while_polkit_requests_come_and_go() -> None:
    """Rereview R1: a stream of D-Bus requests must not let later ssh logins overtake a waiting
    pkexec-queued entry; the earlier ssh is not held back."""
    s4, p, s6, u = ssh(4), pkexec(5), ssh(6), pk(9)
    live = [s4, p, s6, u]
    assert turns.ready(s4, live).ready
    assert not turns.ready(s6, live).ready
    assert not turns.ready(u, live).ready                         # s4 is the head
    assert turns.ready(u, [p, s6, u]).ready                       # s4 done: the D-Bus request
    assert turns.ready(p, [p, s6]).ready                          # then P, before s6


@pytest.mark.parametrize("label", ["pkexec --user root true", "pkexec --keep-cwd /usr/bin/true",
                                   "pkexec --disable-internal-agent true"])
def test_pkexec_options_do_not_hide_the_program(label: str) -> None:
    assert turns.program_of(label) == "true"


@pytest.mark.parametrize("message", ["Authentifizierung ist erforderlich, um »/usr/bin/true« auszuführen",
                                     "Custom message from an exec.path annotation", "pkexec --user"])
def test_an_unlinked_pkexec_request_never_deadlocks(message: str) -> None:
    """Plan review F2: the flow's message does not name the program (`--user`, a translated or a
    custom message), so U links nothing. P is locked (its pkexec runs U), an ssh S queued between."""
    p, s = pkexec(5, "locked"), ssh(6)
    u: turns.PolkitEntry = {**pk(7), "label": message}
    live = [p, s, u]
    assert turns.ready(u, live).ready                             # it takes the lone locked pkexec's place
    assert ahead_label(turns.ready(s, live)) == message
    assert turns.ready(s, [p, s]).ready is False                  # (U gone: P holds again)
    later: turns.PolkitEntry = {**u, "seq": 8}
    two: list[turns.AnyEntry] = [p, pkexec(6, "locked"), later]
    assert turns.places(two)[8] == (8, 8)                         # two locked: no guess


def test_without_a_polkit_request_a_locked_pkexec_holds() -> None:
    p, s = pkexec(5, "locked"), ssh(6)
    assert ahead_label(turns.ready(s, [p, s])) == "pkexec p5"


def wait_edges(live: list[turns.AnyEntry]) -> dict[int, int]:
    edges: dict[int, int] = {}
    for e in live:
        if turns.has_turn(e):
            continue
        v = turns.ready(e, live)
        if v.ahead is not None:
            edges[e["seq"]] = v.ahead["seq"]
    return edges


def test_random_interleavings_always_progress() -> None:
    """Any mix of entries: the wait-for graph has no cycle, at most one waiting entry is ready, none
    while an entry holds its turn, and with no holder (and a free key) someone is ready."""
    rng = random.Random(20261006)
    for _ in range(3000):
        live: list[turns.AnyEntry] = []
        pkexec_seqs: list[int] = []
        for seq in range(1, rng.randint(1, 7) + 1):
            kind = rng.choice(["ssh", "pkexec", "polkit"])
            if kind == "ssh":
                live.append(ssh(seq, rng.choice(["waiting", "waiting", "active"])))
            elif kind == "pkexec":
                live.append(pkexec(seq, rng.choice(["waiting", "locked"])))
                pkexec_seqs.append(seq)
            else:
                link = rng.choice([None, *pkexec_seqs]) if pkexec_seqs else None
                live.append(pk(seq, rng.choice(["waiting", "waiting", "turn"]), links=link))
        polkit_live = any(e["kind"] == "polkit" for e in live)
        holders = [e for e in live if turns.holds(e, polkit_live)]
        edges = wait_edges(live)
        for start in edges:
            seen = {start}
            node = edges.get(start)
            while node is not None:
                assert node not in seen, f"cycle through {node} in {live}"
                seen.add(node)
                node = edges.get(node)
        waiting = [e for e in live if not turns.has_turn(e)]
        ready = [e for e in waiting if turns.ready(e, live).ready]
        assert len(ready) <= 1
        if holders:
            assert ready == []
        elif waiting:
            assert len(ready) == 1, live


def test_many_concurrent_registrations_with_polkit(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    polkit(tl)
    script = ("import sys; sys.path[:0] = sys.argv[1:3]; import turns, pathlib, os;"
              "print(turns.TurnList(pathlib.Path(sys.argv[3])).register('ssh', os.getpid(), 'x', 'y')['seq'])")
    lib = str(turns.__file__).rsplit("/", 1)[0]
    children = [subprocess.Popen(["/usr/bin/python3", "-I", "-c", script, lib, lib.replace("/lib", "/polkit-dialog"),
                                  str(tmp_path / "q")], stdout=subprocess.PIPE, text=True) for _ in range(5)]
    seqs = sorted(int(c.communicate()[0]) for c in children)
    assert seqs == list(range(seqs[0], seqs[0] + 5))



def test_hostile_polkit_text_is_cleaned(tmp_path: Path) -> None:
    tl = turns.TurnList(tmp_path / "q")
    p = tl.register_polkit(me(), "Authorize running '/usr/bin/x\nFAKE'\u202e<b>", "a\x1bb", agent=(1, 1),
                           token="auth-1", limit=60)
    assert p["label"] == "Authorize running '/usr/bin/x FAKE'<b>"
    assert p["requester"] == "a b"
```

- [ ] **Step 2: Run them to see them fail**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_turns.py tests/test_turns_v2.py
```

Expected: FAIL — collection errors `AttributeError: module 'turns' has no attribute 'KeyBusy'` (and `register_polkit`, `ready`, `Verdict` once that is fixed).

- [ ] **Step 3: Implement**

Modify `lib/auth_turn_cli.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/lib/auth_turn_cli.py b/lib/auth_turn_cli.py
index f6e2a47..1028ff6 100644
--- a/lib/auth_turn_cli.py
+++ b/lib/auth_turn_cli.py
@@ -26,7 +26,9 @@ import settings
 import watchdog
 from gate import ssh_gate
 from requester import describe
-from turns import Entry, TurnList, wait_turn
+from turns import AnyEntry, KeyBusy, TurnList, Verdict, ready, wait_turn
+
+KEY_LOGIN = KeyBusy("a security-key login", "a security-key login")
 
 
 def _parser() -> argparse.ArgumentParser:
@@ -59,17 +61,13 @@ def _parser() -> argparse.ArgumentParser:
     return p
 
 
-def _never_busy() -> bool:
-    return False
-
-
 def self_test() -> int:
     with tempfile.TemporaryDirectory() as d:
         tl = TurnList(Path(d))
         entry = tl.register("pkexec", os.getpid(), "self-test", "auth-turn")
         if [e["seq"] for e in tl.live()] != [entry["seq"]]:
             return 1
-        if wait_turn(tl, entry["seq"], timeout=1, busy=_never_busy) != "turn":
+        if wait_turn(tl, entry["seq"], timeout=1) != "turn":
             return 1
         tl.remove(entry["seq"])
         if tl.live():
@@ -81,14 +79,19 @@ def self_test() -> int:
 def _wait(tl: TurnList, seq: int, timeout: float) -> int:
     uid = os.getuid()
 
-    def key_in_use() -> bool:
-        return busy.for_pkexec(uid)
+    def verdict(me: AnyEntry, live: list[AnyEntry]) -> Verdict:
+        return ready(me, live, helpers=[KEY_LOGIN] if busy.for_pkexec(uid) else [])
 
-    def announce(ahead: Entry | None) -> None:
-        what = ahead["label"] if ahead else "a security-key login"
+    announced: list[str] = []
+
+    def announce(v: Verdict, waited: float) -> None:
+        if announced:
+            return
+        what = v.ahead["label"] if v.ahead else (v.busy.long_name if v.busy else KEY_LOGIN.long_name)
+        announced.append(what)
         print(f"pkexec-queued: waiting for another authentication to finish: {what}", file=sys.stderr)
 
-    outcome = wait_turn(tl, seq, timeout=timeout, busy=key_in_use, on_wait=announce)
+    outcome = wait_turn(tl, seq, timeout=timeout, verdict=verdict, on_wait=announce)
     if outcome == "turn":
         return 0
     if outcome == "gone":
```

Modify `lib/gate.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/lib/gate.py b/lib/gate.py
index d4df4ea..bf7de5c 100644
--- a/lib/gate.py
+++ b/lib/gate.py
@@ -22,11 +22,13 @@ import procs
 import settings
 import ssh_args
 from requester import describe
-from turns import Entry, TurnList, wait_turn
+from turns import AnyEntry, KeyBusy, TurnList, Verdict, ready, wait_turn
 
 SSH = "/usr/bin/ssh"
 PYTHON = "/usr/bin/python3"
 ENTRY = Path(__file__).resolve().parent.parent / "bin/auth-turn"
+OTHER_KEY_USE = KeyBusy("a polkit prompt or another security-key login",
+                        "a polkit prompt or another security-key login")
 SHELLS = frozenset({"sh", "bash", "dash", "zsh", "fish", "nu", "auth-turn", "python3", "ksh", "mksh",
                     "ash", "csh", "tcsh", "xonsh", "elvish", "pwsh"})
 
@@ -126,14 +128,19 @@ def _gate(fallback_label: str, tl: TurnList, turn_timeout: float) -> None:
         _log(seq, ssh, label)
         uid = os.getuid()
 
-        def other_key_use() -> bool:
-            return busy.for_ssh(uid, ssh.pid)
+        def verdict(me: AnyEntry, live: list[AnyEntry]) -> Verdict:
+            return ready(me, live, helpers=[OTHER_KEY_USE] if busy.for_ssh(uid, ssh.pid) else [])
 
-        def waiting(ahead: Entry | None) -> None:
-            what = ahead["label"] if ahead else "a polkit prompt or another security-key login"
+        announced: list[str] = []
+
+        def waiting(v: Verdict, waited: float) -> None:
+            if announced:
+                return
+            what = v.ahead["label"] if v.ahead else (v.busy.long_name if v.busy else OTHER_KEY_USE.long_name)
+            announced.append(what)
             print(f"auth-turn: ssh {label} waits for {what}", file=sys.stderr)
 
-        outcome = wait_turn(tl, seq, timeout=turn_timeout, busy=other_key_use, on_wait=waiting)
+        outcome = wait_turn(tl, seq, timeout=turn_timeout, verdict=verdict, on_wait=waiting)
         if outcome == "gone":
             return
         if outcome == "turn" and control_master_alive(resolved):
```

Replace `lib/turns.py` with (most of it changes; the whole file is clearer than a diff):

```python
"""The turn list: one authentication at a time on the security key, in arrival order.

Entries are small JSON files in <runtime>/turns/, named by a counter taken under an flock on
turns/.lock. The lock is taken non-blocking with retries up to a deadline (LockTimeout after it:
callers fail open) and is never held while sleeping.

Two formats live side by side. ssh and pkexec entries stay version 1, so a C1 process still
running reads them (C1's validator accepts extra keys: owners, checking, pin_plug, token,
cancel_requested). An ssh/pkexec entry lives while its process lives (pid and start time, not a
zombie); a pkexec entry in state "locked" lives while a process *holds* (not waits for) an FLOCK
on pkexec.lock; an ssh entry whose ssh has ended stays alive while `checking` (the wrong-PIN check
inside the turn) and one of its `owners` lives. polkit entries are version 2 (a C1 process ignores
them): one per request, written by its companion (`auth-turn polkit-session`). A polkit entry lives
while its companion lives; once the request ends it is a tombstone (`state` "done" or `cancelled`)
that stays, never blocking anyone, until every helper it lists is dead (at most `tombstone_max`).

ready() is the one rule every reader uses to decide whose turn it is.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import stat as stat_mod
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Literal, NotRequired, TypedDict, cast

import fido_locks
import procs
import settings
from textutil import clean

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Sequence

type Kind = Literal["ssh", "pkexec"]
type State = Literal["waiting", "active", "locked"]
type PolkitState = Literal["waiting", "turn", "done"]
type Outcome = Literal["turn", "timeout", "gone", "cancelled"]

VERSION = 1
POLKIT_VERSION = 2
MAX_ENTRY_BYTES = 4096
_POLKIT_LABEL = re.compile(r"^Authorize running '([^'\s]+)")


class LockTimeout(Exception):
    """turns/.lock stayed busy past the deadline."""


class Entry(TypedDict):
    """An ssh or pkexec entry (version 1)."""

    v: int
    seq: int
    kind: Kind
    state: State
    label: str
    requester: str
    pid: int
    pid_start: int
    pin_retries: NotRequired[int]
    pin_plug: NotRequired[str]              # keys.Reading.plug at the gate's reading
    owners: NotRequired[list[list[int]]]    # [pid, start] of our own processes on this entry
    checking: NotRequired[bool]             # the wrong-PIN check runs inside the turn
    token: NotRequired[str]                 # the waiting notification's fixed summary token
    cancel_requested: NotRequired[bool]     # `auth-turn cancel` (a notification click)


class PolkitEntry(TypedDict):
    """A polkit request (version 2), written by its companion."""

    v: int
    seq: int
    kind: Literal["polkit"]
    state: PolkitState
    label: str
    requester: str
    pid: int                    # the companion
    pid_start: int
    agent: list[int]            # [pid, start] of our Quickshell
    links: int | None           # the pkexec entry this request continues
    helpers: list[list[int]]    # [pid, start, connection counter] of each claimed helper
    since: float                # wall clock: waiting started
    deadline: float             # wall clock: since + limit
    cancelled: bool
    token: str
    ended: NotRequired[float]   # wall clock: became a tombstone
    cancel_requested: NotRequired[bool]


type AnyEntry = Entry | PolkitEntry


@dataclass(frozen=True)
class KeyBusy:
    """Something outside the list that keeps the key from being free (display names only)."""

    name: str               # "Brave"
    long_name: str          # "Brave (brave, pid 4120)"
    browser: bool = False


@dataclass(frozen=True)
class Verdict:
    ready: bool
    place: int                       # 1 + queued requests ahead (externals are named, not counted)
    ahead: AnyEntry | None = None    # the entry this one waits for
    busy: KeyBusy | None = None      # or what outside the list has the key


def _ints(value: object, length: int) -> bool:
    return (isinstance(value, list) and len(cast("list[object]", value)) == length
            and all(type(x) is int for x in cast("list[object]", value)))


def _valid_v1(d: dict[str, object]) -> Entry | None:
    if any(type(d.get(k)) is not int for k in ("v", "seq", "pid", "pid_start")):
        return None
    if d.get("kind") not in ("ssh", "pkexec") or d.get("state") not in ("waiting", "active", "locked"):
        return None
    if not isinstance(d.get("label"), str) or not isinstance(d.get("requester"), str):
        return None
    if "pin_retries" in d and type(d["pin_retries"]) is not int:
        return None
    for key in ("pin_plug", "token"):
        if key in d and not isinstance(d[key], str):
            return None
    for key in ("checking", "cancel_requested"):
        if key in d and type(d[key]) is not bool:
            return None
    if "owners" in d:
        owners = d["owners"]
        if not isinstance(owners, list) or not all(_ints(o, 2) for o in cast("list[object]", owners)):
            return None
    if d["v"] != VERSION:
        return None
    return cast("Entry", d)


def _valid_polkit(d: dict[str, object]) -> PolkitEntry | None:
    if d.get("v") != POLKIT_VERSION or d.get("kind") != "polkit":
        return None
    if any(type(d.get(k)) is not int for k in ("seq", "pid", "pid_start")):
        return None
    if d.get("state") not in ("waiting", "turn", "done") or type(d.get("cancelled")) is not bool:
        return None
    if not all(isinstance(d.get(k), str) for k in ("label", "requester", "token")):
        return None
    if not all(type(d.get(k)) in (int, float) for k in ("since", "deadline")):
        return None
    if not _ints(d.get("agent"), 2) or not (d.get("links") is None or type(d.get("links")) is int):
        return None
    helpers = d.get("helpers")
    if not isinstance(helpers, list) or not all(_ints(h, 3) for h in cast("list[object]", helpers)):
        return None
    if "ended" in d and type(d["ended"]) not in (int, float):
        return None
    if "cancel_requested" in d and type(d["cancel_requested"]) is not bool:
        return None
    return cast("PolkitEntry", d)


def _valid(data: object) -> AnyEntry | None:
    if not isinstance(data, dict):
        return None
    d = cast("dict[str, object]", data)
    return _valid_polkit(d) if d.get("kind") == "polkit" else _valid_v1(d)


def _read_small(path: Path, maxlen: int = MAX_ENTRY_BYTES) -> bytes | None:
    """Read a small file safely: no symlinks, FIFOs, or blocking, with a size cap."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        if not stat_mod.S_ISREG(os.fstat(fd).st_mode):
            return None
        data = os.read(fd, maxlen + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    if len(data) > maxlen:
        return None
    return data


def read_entry(path: Path) -> AnyEntry | None:
    """Read one entry without following links, blocking on FIFOs, or reading large files."""
    data = _read_small(path, MAX_ENTRY_BYTES)
    if data is None:
        return None
    try:
        return _valid(json.loads(data))
    except ValueError:
        return None


def flock_held(path: Path) -> bool:
    """True if some process holds (not merely waits for) an FLOCK on this file."""
    try:
        st = path.stat()
    except OSError:
        return False
    key = (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)
    try:
        lines = (Path(procs.PROC) / "locks").read_text().splitlines()
    except OSError:
        return False
    return any(not waiting for _pid, _path, waiting in fido_locks.parse_locks({key: str(path)}, lines))


def is_tombstone(entry: PolkitEntry) -> bool:
    return entry["state"] == "done" or entry["cancelled"]


def has_turn(entry: AnyEntry) -> bool:
    """The entry holds its turn: an ssh login on the key, a pkexec whose polkit flow runs, a polkit
    request shown to the user."""
    return entry["state"] in ("active", "locked", "turn")


def place_key(entry: AnyEntry) -> tuple[int, int]:
    """Queue order: a polkit request that continues a pkexec-queued entry takes that entry's place."""
    if entry["kind"] == "polkit" and entry["links"] is not None:
        return entry["links"], entry["seq"]
    return entry["seq"], entry["seq"]


# pkexec's own options before the program (polkit 127 pkexec.c): `--user NAME`, `--keep-cwd`,
# `--disable-internal-agent`, `--version`, `--help`.
_PKEXEC_VALUE_OPTS = frozenset({"--user", "-u"})


def program_of(label: str) -> str | None:
    """The program a pkexec entry ("pkexec [--user root] /usr/bin/true a") or a polkit request
    ("Authorize running '/usr/bin/true a'") runs, as a base name; None for anything else."""
    words = label.split()
    if words[:1] == ["pkexec"]:
        i = 1
        while i < len(words) and words[i].startswith("-"):
            i += 2 if words[i] in _PKEXEC_VALUE_OPTS else 1
        return Path(words[i]).name if i < len(words) else None
    m = _POLKIT_LABEL.match(label)
    return Path(m.group(1)).name if m else None


def holds(entry: AnyEntry, polkit_live: bool) -> bool:
    """The entry holds the key's turn for everyone else. A locked pkexec entry does not while a
    polkit request is live: its key use happens only through a polkit flow, and that flow is (or,
    Quickshell running one flow at a time, waits behind) the live polkit request."""
    return has_turn(entry) and not (entry["kind"] == "pkexec" and polkit_live)


def places(live: Sequence[AnyEntry]) -> dict[int, tuple[int, int]]:
    """Each live entry's place in line (`place_key`), with one addition: while exactly one pkexec
    entry is locked and no polkit request links it, the first unlinked polkit request after it
    takes its place (its flow is almost certainly that pkexec's: the message named no program we
    could match, e.g. `--user`, a translation or a custom message)."""
    found = {e["seq"]: place_key(e) for e in live}
    locked = [e for e in live if e["kind"] == "pkexec" and e["state"] == "locked"]
    linked = {e["links"] for e in live if e["kind"] == "polkit" and e["links"] is not None}
    if len(locked) == 1 and locked[0]["seq"] not in linked:
        p = locked[0]
        heir = next((e for e in sorted(live, key=lambda e: e["seq"])
                     if e["kind"] == "polkit" and e["links"] is None and e["seq"] > p["seq"]), None)
        if heir is not None:
            found[heir["seq"]] = (p["seq"], heir["seq"])
    return found


def ready(me: AnyEntry, live: Sequence[AnyEntry], busy: Sequence[KeyBusy] = (),
          helpers: Sequence[KeyBusy] = ()) -> Verdict:
    """Whether `me` may take its turn now, and if not, what it waits for.

    `live`: the live entries (`me` may be among them). `busy`: key users outside the list that
    hold the lock or have the key open. `helpers`: polkit helpers of this user that no entry lists
    (they hold back ssh and pkexec only).

    One head at a time, so no request can wait, directly or through others, for one that waits
    for it: an entry holding its turn (`holds`) blocks everyone; otherwise the head is the first
    eligible entry in place order (`places`), and everyone else waits for that head. While a
    polkit request is live, a pkexec entry is never the head and a locked one never blocks (so a
    polkit request never waits behind a pkexec-queued entry, linked or not), and a waiting pkexec
    entry keeps its place: ssh and pkexec entries behind it are not eligible either, only polkit
    requests (which the pkexec could not get past anyway, Quickshell running one flow at a time)."""
    everyone = [*(e for e in live if e["seq"] != me["seq"]), me]
    key = places(everyone)
    polkit_live = any(e["kind"] == "polkit" for e in everyone)
    waiting_pkexec = [key[e["seq"]] for e in everyone if e["kind"] == "pkexec" and not has_turn(e)]
    held_back_after = min(waiting_pkexec) if polkit_live and waiting_pkexec else None

    def eligible(e: AnyEntry) -> bool:
        if has_turn(e) or (e["kind"] == "pkexec" and polkit_live):
            return False
        return not (e["kind"] != "polkit" and held_back_after is not None and key[e["seq"]] > held_back_after)

    holders = [e for e in everyone if e["seq"] != me["seq"] and holds(e, polkit_live)]
    queue = sorted((e for e in everyone if eligible(e)), key=lambda e: key[e["seq"]])
    mine = key[me["seq"]]
    ahead_count = sum(1 for e in everyone if e["seq"] != me["seq"] and not has_turn(e)
                      and key[e["seq"]] < mine and not (me["kind"] == "polkit" and e["kind"] == "pkexec"))
    place = 1 + len(holders) + ahead_count
    if holders:
        return Verdict(ready=False, place=place, ahead=holders[0])
    if has_turn(me):
        return Verdict(ready=True, place=place)
    if not eligible(me):
        head = queue[0] if queue else next(e for e in everyone if e["kind"] == "polkit")
        return Verdict(ready=False, place=place, ahead=head)
    if queue[0]["seq"] != me["seq"]:
        return Verdict(ready=False, place=place, ahead=queue[0])
    if busy:
        return Verdict(ready=False, place=place, busy=busy[0])
    if me["kind"] != "polkit" and helpers:
        return Verdict(ready=False, place=place, busy=helpers[0])
    return Verdict(ready=True, place=place)


class TurnList:
    def __init__(self, root: Path | None = None, lock_wait: float | None = None) -> None:
        self.root: Path = root or settings.runtime_dir()
        self.dir: Path = self.root / "turns"
        self.pkexec_lock: Path = self.root / "pkexec.lock"
        self.lock_wait: float = settings.seconds("lock_wait") if lock_wait is None else lock_wait

    def ensure(self) -> None:
        for d in (self.root, self.dir):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
            d.chmod(0o700)

    @contextlib.contextmanager
    def locked(self) -> Generator[None]:
        self.ensure()
        fd = os.open(self.dir / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            deadline = time.monotonic() + self.lock_wait
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise LockTimeout(str(self.dir / ".lock")) from None
                    time.sleep(0.01)
            yield
        finally:
            os.close(fd)

    def _path(self, seq: int) -> Path:
        return self.dir / f"{seq}.json"

    def _write(self, path: Path, text: str) -> None:
        tmp = self.dir / f".tmp-{os.getpid()}"
        tmp.unlink(missing_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        tmp.replace(path)

    def _all(self) -> list[AnyEntry]:
        found: list[AnyEntry] = []
        for path in self.dir.glob("[0-9]*.json"):
            entry = read_entry(path)
            if entry is not None:
                found.append(entry)
        return sorted(found, key=lambda e: e["seq"])

    def _next_seq(self) -> int:
        try:
            data = _read_small(self.dir / ".seq", 20)
            current = int(data.decode().strip()) if data else 0
        except (ValueError, UnicodeDecodeError, OSError):
            current = 0
        current = max([current, *(e["seq"] for e in self._all())])
        self._write(self.dir / ".seq", str(current + 1))
        return current + 1

    def register(self, kind: Kind, pid: int, label: str, requester: str) -> Entry:
        proc = procs.stat(pid)
        if proc is None:
            raise ProcessLookupError(pid)
        with self.locked():
            seq = self._next_seq()
            entry: Entry = {"v": VERSION, "seq": seq, "kind": kind, "state": "waiting",
                            "label": clean(label), "requester": clean(requester),
                            "pid": pid, "pid_start": proc.start}
            self._write(self._path(seq), json.dumps(entry))
        return entry

    def _claim_link(self, program: str) -> Entry | None:
        """The oldest live, locked pkexec entry for `program` that no polkit request links yet."""
        taken = {e["links"] for e in self._all() if e["kind"] == "polkit" and e["links"] is not None}
        for e in self._all():
            if (e["kind"] == "pkexec" and e["state"] == "locked" and e["seq"] not in taken
                    and program_of(e["label"]) == program and self.is_alive(e)):
                return e
        return None

    def register_polkit(self, pid: int, label: str, requester: str, *, agent: tuple[int, int],
                        token: str, limit: float, now: float | None = None) -> PolkitEntry:
        """A polkit request's entry; it links the pkexec-queued entry it continues (at most one
        request per pkexec entry, and only one that runs the same program)."""
        proc = procs.stat(pid)
        if proc is None:
            raise ProcessLookupError(pid)
        since = time.time() if now is None else now
        program = program_of(clean(label))
        with self.locked():
            seq = self._next_seq()
            link = self._claim_link(program) if program else None
            entry: PolkitEntry = {
                "v": POLKIT_VERSION, "seq": seq, "kind": "polkit", "state": "waiting",
                "label": clean(label), "requester": link["requester"] if link else clean(requester),
                "pid": pid, "pid_start": proc.start, "agent": [agent[0], agent[1]],
                "links": link["seq"] if link else None, "helpers": [], "since": since,
                "deadline": since + limit, "cancelled": False, "token": clean(token, 40)}
            self._write(self._path(seq), json.dumps(entry))
        return entry

    def update(self, seq: int, *, state: State | None = None, pin_retries: int | None = None,
               pin_plug: str | None = None, checking: bool | None = None, token: str | None = None,
               add_owner: tuple[int, int] | None = None) -> bool:
        """Change an ssh or pkexec entry; False if it is gone (or is not one)."""
        with self.locked():
            entry = read_entry(self._path(seq))
            if entry is None or entry["kind"] == "polkit":
                return False
            if state is not None:
                entry["state"] = state
            if pin_retries is not None:
                entry["pin_retries"] = pin_retries
            if pin_plug is not None:
                entry["pin_plug"] = pin_plug
            if checking is not None:
                entry["checking"] = checking
            if token is not None:
                entry["token"] = token
            if add_owner is not None and list(add_owner) not in entry.get("owners", []):
                entry["owners"] = [*entry.get("owners", []), list(add_owner)]
            self._write(self._path(seq), json.dumps(entry))
            return True

    def update_polkit(self, seq: int, *, state: PolkitState | None = None,
                      cancelled: bool | None = None, ended: float | None = None) -> PolkitEntry | None:
        """Change a polkit entry; None if it is gone."""
        with self.locked():
            entry = read_entry(self._path(seq))
            if entry is None or entry["kind"] != "polkit":
                return None
            if state is not None:
                entry["state"] = state
            if cancelled is not None:
                entry["cancelled"] = cancelled
            if ended is not None:
                entry["ended"] = ended
            self._write(self._path(seq), json.dumps(entry))
            return entry

    def request_cancel(self, seq: int, start: int) -> bool:
        """`auth-turn cancel`: mark a still-waiting entry (pid start time checked) for its owner to
        cancel. False when it has its turn, has ended, or is another process's."""
        with self.locked():
            entry = read_entry(self._path(seq))
            if entry is None or entry["pid_start"] != start or entry["state"] != "waiting":
                return False
            if entry["kind"] == "polkit" and is_tombstone(entry):
                return False
            if not self.is_alive(entry):
                return False
            entry["cancel_requested"] = True
            self._write(self._path(seq), json.dumps(entry))
            return True

    def get(self, seq: int) -> AnyEntry | None:
        return read_entry(self._path(seq))

    def remove(self, seq: int) -> None:
        with self.locked():
            self._path(seq).unlink(missing_ok=True)

    def is_alive(self, entry: AnyEntry) -> bool:
        if entry["kind"] == "polkit":
            return not is_tombstone(entry) and procs.alive(entry["pid"], entry["pid_start"])
        if procs.alive(entry["pid"], entry["pid_start"]):
            if entry["kind"] == "pkexec" and entry["state"] == "locked":
                return flock_held(self.pkexec_lock)
            return True
        return entry.get("checking", False) and any(procs.alive(p, s) for p, s in entry.get("owners", []))

    def _stale(self, entry: AnyEntry, now: float) -> bool:
        """Not live, and not a tombstone worth keeping (some helper alive, within tombstone_max)."""
        if self.is_alive(entry):
            return False
        if entry["kind"] != "polkit":
            return True
        if not any(procs.alive(pid, start) for pid, start, _ in entry["helpers"]):
            return True
        try:
            ended = entry.get("ended", self._path(entry["seq"]).stat().st_mtime)
        except OSError:
            return True
        return now - ended >= settings.seconds("tombstone_max")

    def live(self) -> list[AnyEntry]:
        """Live entries in order; prunes stale entries and dead writers' temp files (under the lock).
        Tombstones whose helpers still live are kept on disk but not returned."""
        now = time.time()
        with self.locked():
            keep: list[AnyEntry] = []
            for entry in self._all():
                if self.is_alive(entry):
                    keep.append(entry)
                elif self._stale(entry, now):
                    self._path(entry["seq"]).unlink(missing_ok=True)
            for tmp in self.dir.glob(".tmp-*"):
                pid = tmp.name.removeprefix(".tmp-")
                if pid.isdigit() and procs.stat(int(pid)) is None:
                    tmp.unlink(missing_ok=True)
            return keep

    def entries(self) -> list[AnyEntry]:
        """Every readable entry, live or not (tombstones too), for ownership: no lock, no cleanup."""
        if not self.dir.is_dir():
            return []
        return self._all()

    def snapshot(self) -> list[AnyEntry]:
        """Live entries in order, for display: no lock, no cleanup."""
        return [e for e in self.entries() if self.is_alive(e)]

    def find_pid(self, pid: int, start: int) -> AnyEntry | None:
        return next((e for e in self.snapshot() if e["pid"] == pid and e["pid_start"] == start), None)


def wait_turn(tl: TurnList, seq: int, *, timeout: float,
              verdict: Callable[[AnyEntry, list[AnyEntry]], Verdict] = ready,
              poll: float | None = None, clock: Callable[[], float] = time.monotonic,
              sleep: Callable[[float], None] = time.sleep,
              on_wait: Callable[[Verdict, float], None] | None = None) -> Outcome:
    """Wait until `verdict` says `seq` may go; then mark it active.

    "gone": the entry disappeared (its process died, or someone removed it). "cancelled": a cancel
    was requested (`auth-turn cancel`). `on_wait` is called on every poll while waiting, with the
    verdict and the seconds waited so far."""
    interval = settings.seconds("waiter_poll") if poll is None else poll
    started = clock()
    while True:
        entries = tl.live()
        me = next((e for e in entries if e["seq"] == seq), None)
        if me is None:
            return "gone"
        if me.get("cancel_requested", False):
            return "cancelled"
        v = verdict(me, entries)
        if v.ready:
            if not tl.update(seq, state="active"):
                return "gone"
            return "turn"
        if on_wait is not None:
            on_wait(v, clock() - started)
        if clock() - started >= timeout:
            return "timeout"
        sleep(interval)
```

- [ ] **Step 4: Run the tests and the gate**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_turns.py tests/test_turns_v2.py
make gate
make test
```

Expected: `make gate` clean; `make test`: `317 passed`, `153 model tests pass`, `77 askpass model tests pass`, `all passed`.

- [ ] **Step 5: Commit**

```bash
git add lib/auth_turn_cli.py lib/gate.py lib/turns.py tests/test_turns.py tests/test_turns_v2.py
git commit -q -m "C2 task 4: turn list v2 (polkit entries, tombstones, links, owners, checking) and one ready rule

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

---

### Task 5: the root PAM waiter (`auth-turn-pam`)

Run by `pam_exec` directly above `pam_u2f` in `/etc/pam.d/polkit-1`, as root, in every polkit
authentication. It decides nothing: it finds the entry that lists its parent helper and obeys it.
`pam_exec` returns `PAM_SUCCESS` only for a clean exit 0, and the line is
`[success=1 default=ignore]`, so exit 0 skips `pam_u2f` (the stack then asks for the password; a
cancelled request's socket is closed, so `pam_unix` fails at once) and everything else — exit 1,
any exception, a signal, SIGALRM's default action — lets `pam_u2f` run as today. Skipping
`pam_u2f` can never grant anything (security review V1).

The rules from the reviews are all here: exit 0 from one line in `main()`, only after `decide()`
has seen the same "skip" twice (cancelled or tombstone, or not the newest helper of its entry, and
exactly one entry lists it); `main()` turns every other path into `os._exit(1)`; no signal handler;
the uid from the helper's cgroup (systemd sets it from the socket peer), not `PAM_USER`; reads
through directory fds (`O_DIRECTORY|O_NOFOLLOW`, owner and 0700 checked; entries regular,
single-link, the user's, at most 4 KiB, at most 256 names, anything else falls back); the PAM file
must still have `pam_u2f` right after our line; `alarm(deadline - now + 15)`; before `exit 1` on a
turn, a bounded safety check for lock-free openers only root can see (another uid's). It imports
only the standard library and `fido_locks`; tests drive it through a `Config` in a child process.

v2: the current helper is the newest by `(start ticks, counter)` — `current_key()`, the same rule
the companion's claiming uses (plan review F8: a helper-socket restart sets the counter back to 0).
The alarm's bounds are a tested pure function, `alarm_seconds()` (alarm() counts relative time, so
a later wall-clock jump does not move it). The entry-point test reads no real stack: it runs with
the trial service name, whose file does not exist.

**Files:**
- Create: `bin/auth-turn-pam`
- Create: `lib/pam_waiter.py`
- Modify: `pyproject.toml`
- Test (create): `tests/test_pam_waiter.py`

**Interfaces:**
- Consumes: `fido_locks` (module-level paths, set from the `Config`).
- Produces (`pam_waiter`): `WAITER`, `WAITER_LINE`, `SERVICES`, `MAX_ENTRIES = 256`, `MAX_BYTES = 4096`; `Refused`; `Config(proc, run_user, pam_dir, service, sys_hidraw, dev, parent, poll=0.1, claim_wait=2.0, safety_max=2.0, first_alarm=90, max_alarm=600, log=True)` and `Config.real()`; `HelperUnit(nr: int, peer: int, uid: int)`; `Seen`; `parse_helper_unit(cgroup_text: str, prefix: str = "polkit-agent-helper") -> HelperUnit | None`; `pam_fields(line) -> tuple[str, str, str, list[str]] | None`; `is_waiter_line(line) -> bool`; `is_u2f_line(line) -> bool`; `waiter_before_u2f(text) -> bool`; `open_turns(cfg, uid) -> int | None`; `read_entries(turns_fd, uid) -> list[Seen]`; `current_key(helper: tuple[int, int, int]) -> tuple[int, int]`; `alarm_seconds(cfg, deadline, now) -> int`; `judge(entries, me, proc) -> tuple[Literal["none","wait","turn","skip","release"], Seen | None]`; `safety_check(cfg, uid, skip)`; `decide(cfg) -> bool`; `main(cfg=None) -> NoReturn`. Entry point `bin/auth-turn-pam`.

- [ ] **Step 1: Write the failing tests**

Create `tests/test_pam_waiter.py`:

```python
"""pam_waiter (root): exit codes, obeying the entry, dirfd-relative reads, refusals, cgroup uid.

The waiter runs in a child process (`run_waiter`), so its os._exit codes and signal deaths are
observed exactly as pam_exec sees them. It never reads the environment for paths: every path comes
from a Config, pointed at the fake tree here.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import time
from dataclasses import asdict, replace
from pathlib import Path
from typing import TYPE_CHECKING

import pam_waiter as w
import pytest

if TYPE_CHECKING:
    from conftest import FakeSystem

REPO = Path(__file__).resolve().parent.parent
UID = os.getuid()
PAM_OK = f"{w.WAITER_LINE}\nauth      sufficient pam_u2f.so cue authfile=/etc/fido2/fido2\nauth      required pam_unix.so\n"
CGROUP = f"0::/system.slice/system-polkit\\x2dagent\\x2dhelper.slice/polkit-agent-helper@41-81921-1139633_1113947-{UID}.service\n"
HELPER, HELPER_START, COMPANION, COMPANION_START = 7000, 5000, 7100, 4900


def setup(fake: FakeSystem, tmp_path: Path, *, pam: str = PAM_OK, cgroup: str = CGROUP) -> w.Config:
    (tmp_path / "pam.d").mkdir(exist_ok=True)
    (tmp_path / "pam.d" / "polkit-1").write_text(pam)
    (fake.proc / "self").mkdir(exist_ok=True)
    (fake.proc / "self" / "cgroup").write_text(cgroup)
    fake.process(HELPER, "polkit-agent-he", start_ticks=HELPER_START, uid=0)
    fake.process(COMPANION, "python3", start_ticks=COMPANION_START)
    turns = tmp_path / "ru" / str(UID) / "omarchy-auth-prompts" / "turns"
    turns.mkdir(parents=True, mode=0o700, exist_ok=True)
    turns.parent.chmod(0o700)
    return w.Config(proc=str(fake.proc), run_user=str(tmp_path / "ru"), pam_dir=str(tmp_path / "pam.d"),
                    sys_hidraw=str(fake.sys_hidraw), dev=str(fake.dev), parent=HELPER, poll=0.02,
                    claim_wait=0.3, safety_max=0.3, log=False)


def turns_dir(cfg: w.Config) -> Path:
    return Path(cfg.run_user) / str(UID) / "omarchy-auth-prompts" / "turns"


def entry(cfg: w.Config, seq: int = 9, *, state: str = "waiting", cancelled: bool = False,
          helpers: list[list[int]] | None = None, deadline: float | None = None, **extra: object) -> Path:
    data: dict[str, object] = {
        "v": 2, "seq": seq, "kind": "polkit", "state": state, "label": "x", "requester": "y",
        "pid": COMPANION, "pid_start": COMPANION_START, "agent": [1139633, 1], "links": None,
        "helpers": [[HELPER, HELPER_START, 41]] if helpers is None else helpers,
        "since": time.time(), "deadline": time.time() + 60 if deadline is None else deadline,
        "cancelled": cancelled, "token": "auth-0001", **extra}
    path = turns_dir(cfg) / f"{seq}.json"
    path.write_text(json.dumps(data))
    return path


CODE = ("import json, sys; sys.path[:0] = sys.argv[1:3]; import pam_waiter as w;"
        "w.main(w.Config(**json.loads(sys.argv[3])))")


def run_waiter(cfg: w.Config, timeout: float = 10) -> int:
    """The waiter's exit status as pam_exec sees it: the exit code, or -signal."""
    done = subprocess.run(["/usr/bin/python3", "-I", "-c", CODE, str(REPO / "lib"), str(REPO / "polkit-dialog"),
                           json.dumps(asdict(cfg))], capture_output=True, timeout=timeout, check=False)
    return done.returncode


# ---- pure parts ----------------------------------------------------------------------------

@pytest.mark.parametrize(("text", "unit"), [
    (CGROUP, w.HelperUnit(nr=41, peer=1139633, uid=UID)),
    ("0::/system.slice/polkit-agent-helper@2-8193-1000.service\n", w.HelperUnit(nr=2, peer=8193, uid=1000)),
    ("0::/user.slice/user-1000.slice/session-2.scope\n", None),
    ("0::/system.slice/polkit-agent-helper@x-1-1000.service\n", None),
    ("", None),
])
def test_parse_helper_unit(text: str, unit: w.HelperUnit | None) -> None:
    assert w.parse_helper_unit(text) == unit


@pytest.mark.parametrize(("pam", "ok"), [
    (PAM_OK, True),
    (PAM_OK.replace("auth      sufficient pam_u2f.so", "# a comment\nauth      sufficient pam_u2f.so"), True),
    (PAM_OK.replace("sufficient pam_u2f.so", "sufficient pam_fprintd.so"), False),    # fido2 removed
    (PAM_OK.replace(w.WAITER_LINE, w.WAITER_LINE + "\nauth optional pam_exec.so /x"), False),  # a line between
    ("auth sufficient pam_u2f.so cue\nauth required pam_unix.so\n", False),           # not installed
    (PAM_OK.replace("quiet_log ", ""), False),                                         # not exactly ours
])
def test_waiter_before_u2f(pam: str, ok: bool) -> None:
    assert w.waiter_before_u2f(pam) is ok


def test_pam_fields_with_a_bracketed_control() -> None:
    assert w.pam_fields(w.WAITER_LINE) == ("auth", "[success=1 default=ignore]", "pam_exec.so",
                                           ["quiet", "quiet_log", w.WAITER])
    assert w.pam_fields("   # nothing") is None


# ---- exits ---------------------------------------------------------------------------------

def test_turn_exits_one(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path)
    entry(cfg, state="turn")
    assert run_waiter(cfg) == 1


def test_cancelled_exits_zero_and_promptly(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path)
    entry(cfg, cancelled=True)
    started = time.monotonic()
    assert run_waiter(cfg) == 0
    assert time.monotonic() - started < 3


def test_done_tombstone_exits_zero(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path)
    entry(cfg, state="done")
    assert run_waiter(cfg) == 0


def test_orphan_helper_exits_zero(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path)
    entry(cfg, state="turn", helpers=[[HELPER, HELPER_START, 41], [7001, 5100, 42]])
    assert run_waiter(cfg) == 0


def test_the_current_helper_is_newest_by_start_then_counter(fake: FakeSystem, tmp_path: Path) -> None:
    """A helper-socket restart sets the counter back to 0: the newer helper is still the current one."""
    cfg = setup(fake, tmp_path)
    entry(cfg, state="turn", helpers=[[7001, HELPER_START - 100, 41], [HELPER, HELPER_START, 0]])
    assert run_waiter(cfg) == 1                                 # current, not an orphan
    assert w.current_key((1, 5, 0)) > w.current_key((2, 4, 99))


def test_alarm_follows_the_deadline_within_its_bounds() -> None:
    cfg = w.Config()
    assert w.alarm_seconds(cfg, 1060.0, 1000.0) == 75
    assert w.alarm_seconds(cfg, 900.0, 1000.0) == 1
    assert w.alarm_seconds(cfg, 99999.0, 1000.0) == 600


def test_two_entries_listing_this_helper_run_pam_u2f(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path)
    entry(cfg, 9, cancelled=True)
    entry(cfg, 10, cancelled=True)
    assert run_waiter(cfg) == 1


def test_waits_while_waiting_then_obeys_turn(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path)
    path = entry(cfg)
    child = subprocess.Popen(["/usr/bin/python3", "-I", "-c", CODE, str(REPO / "lib"), str(REPO / "polkit-dialog"),
                              json.dumps(asdict(cfg))])
    time.sleep(0.5)
    assert child.poll() is None                                 # still waiting
    data = json.loads(path.read_text())
    data["state"] = "turn"
    path.write_text(json.dumps(data))
    assert child.wait(timeout=5) == 1


def test_not_listed_falls_back_after_the_claim_wait(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path)
    entry(cfg, helpers=[])
    started = time.monotonic()
    assert run_waiter(cfg) == 1
    assert 0.25 <= time.monotonic() - started < 3


def test_dead_companion_falls_back(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path)
    entry(cfg)
    (fake.proc / str(COMPANION) / "stat").unlink()
    assert run_waiter(cfg) == 1


def test_vanished_entry_falls_back(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path)
    path = entry(cfg)
    child = subprocess.Popen(["/usr/bin/python3", "-I", "-c", CODE, str(REPO / "lib"), str(REPO / "polkit-dialog"),
                              json.dumps(asdict(cfg))])
    time.sleep(0.3)
    path.unlink()
    assert child.wait(timeout=5) == 1


@pytest.mark.parametrize("pam", ["", "auth sufficient pam_u2f.so cue\nauth required pam_unix.so\n"])
def test_pam_file_without_our_line_right_before_u2f_exits_one_at_once(fake: FakeSystem, tmp_path: Path,
                                                                      pam: str) -> None:
    cfg = setup(fake, tmp_path, pam=pam)
    entry(cfg, cancelled=True)                                  # would skip: ignored
    assert run_waiter(cfg) == 1


def test_the_trial_service_needs_the_trial_unit_and_only_it(fake: FakeSystem, tmp_path: Path) -> None:
    trial = CGROUP.replace("polkit-agent-helper@", "auth-turn-trial@")
    cfg = setup(fake, tmp_path, cgroup=trial)
    (tmp_path / "pam.d" / "auth-turn-trial").write_text(PAM_OK)
    entry(cfg, cancelled=True)
    assert run_waiter(cfg) == 1                                 # polkit-1 never takes the trial unit
    assert run_waiter(replace(cfg, service="auth-turn-trial")) == 0
    cfg = setup(fake, tmp_path)                                 # and the trial never takes a helper
    assert run_waiter(replace(cfg, service="auth-turn-trial")) == 1


def test_uid_comes_from_the_cgroup_not_pam_user(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path, cgroup=CGROUP.replace(f"-{UID}.service", "-4242.service"))
    entry(cfg, cancelled=True)                                  # the user's list, but uid 4242's is read
    assert run_waiter(cfg) == 1
    cfg = setup(fake, tmp_path, cgroup="0::/user.slice/user-1000.slice/session-2.scope\n")
    assert run_waiter(cfg) == 1                                 # not a helper at all


@pytest.mark.parametrize("damage", ["symlink-dir", "mode", "symlink-entry", "fifo", "big", "links", "many"])
def test_refusals_fall_back(fake: FakeSystem, tmp_path: Path, damage: str) -> None:
    cfg = setup(fake, tmp_path)
    turns = turns_dir(cfg)
    path = entry(cfg, cancelled=True)
    if damage == "symlink-dir":
        real = turns.parent.parent / "elsewhere"
        turns.parent.rename(real)
        turns.parent.symlink_to(real)
    elif damage == "mode":
        turns.chmod(0o755)
    elif damage == "symlink-entry":
        target = tmp_path / "t.json"
        path.rename(target)
        path.symlink_to(target)
    elif damage == "fifo":
        os.mkfifo(turns / "10.json")
    elif damage == "big":
        path.write_text(json.dumps({**json.loads(path.read_text()), "pad": "x" * 5000}))
    elif damage == "links":
        os.link(path, tmp_path / "hardlink")
    else:
        for i in range(w.MAX_ENTRIES + 1):
            (turns / f".junk-{i}").touch()
    assert run_waiter(cfg) == 1


def test_unrelated_names_and_other_versions_are_ignored(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path)
    (turns_dir(cfg) / ".seq").write_text("9")
    (turns_dir(cfg) / "3.json").write_text(json.dumps({"v": 1, "seq": 3, "kind": "ssh"}))
    entry(cfg, cancelled=True)
    assert run_waiter(cfg) == 0


# ---- every other path is non-zero -----------------------------------------------------------

def test_sigalrm_keeps_its_default_action(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path)
    entry(cfg, deadline=time.time() - 14.5)                     # alarm(deadline - now + 15) = 1 s
    assert run_waiter(cfg) == -signal.SIGALRM


def test_sigterm_and_sigkill_are_non_zero(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path)
    entry(cfg)
    for sig in (signal.SIGTERM, signal.SIGKILL, signal.SIGINT):
        child = subprocess.Popen(["/usr/bin/python3", "-I", "-c", CODE, str(REPO / "lib"),
                                  str(REPO / "polkit-dialog"), json.dumps(asdict(cfg))])
        time.sleep(0.4)
        child.send_signal(sig)
        assert child.wait(timeout=5) != 0


@pytest.mark.parametrize("bad", ["{", "[]", '{"v": 2, "kind": "polkit"}'])
def test_garbage_entries_never_exit_zero(fake: FakeSystem, tmp_path: Path, bad: str) -> None:
    cfg = setup(fake, tmp_path)
    (turns_dir(cfg) / "9.json").write_text(bad)
    assert run_waiter(cfg) == 1


def test_an_exception_inside_decide_exits_one(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path)
    entry(cfg, cancelled=True)
    code = CODE.replace("w.main(", "w.judge = None; w.main(")   # judge() now raises TypeError
    done = subprocess.run(["/usr/bin/python3", "-I", "-c", code, str(REPO / "lib"), str(REPO / "polkit-dialog"),
                           json.dumps(asdict(cfg))], capture_output=True, timeout=10, check=False)
    assert done.returncode == 1


def test_exit_zero_is_one_line() -> None:
    source = (REPO / "lib/pam_waiter.py").read_text()
    assert source.count("os._exit(0)") == 1
    assert "sys.exit" not in source
    assert "signal.signal(" not in source                      # no handler: SIGALRM kills


def test_the_entry_point_outside_a_helper_exits_one() -> None:
    # The trial service's file does not exist outside the live trial: nothing in /etc is read as a stack.
    done = subprocess.run([str(REPO / "bin/auth-turn-pam")], capture_output=True, timeout=10, check=False,
                          env={"PATH": "/usr/bin", "PAM_SERVICE": "auth-turn-trial"})
    assert done.returncode == 1


# ---- the safety check ----------------------------------------------------------------------

def test_a_lock_free_opener_of_another_uid_delays_the_release(fake: FakeSystem, tmp_path: Path) -> None:
    cfg = setup(fake, tmp_path)
    node = fake.hidraw("hidraw2", bytes([0x06, 0xD0, 0xF1]))
    fake.process(8000, "fwupd", uid=0, fds={"9": node})
    entry(cfg, state="turn")
    started = time.monotonic()
    assert run_waiter(cfg) == 1
    assert time.monotonic() - started >= 0.3                    # held back up to safety_max
    (fake.proc / "8000" / "fd" / "9").unlink()
    fake.process(8001, "fwupd", uid=UID, fds={"9": node})       # the user's own: the companion saw it
    started = time.monotonic()
    assert run_waiter(cfg) == 1
    assert time.monotonic() - started < 0.3 + 0.25
```

- [ ] **Step 2: Run them to see them fail**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_pam_waiter.py
```

Expected: FAIL — `ModuleNotFoundError: No module named 'pam_waiter'`.

- [ ] **Step 3: Implement**

Create `bin/auth-turn-pam`:

```python
#!/usr/bin/python3 -I
"""auth-turn-pam: the root PAM waiter's entry point; the logic is in lib/pam_waiter.py."""

import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent / d) for d in ("lib", "polkit-dialog")]

from pam_waiter import main  # noqa: E402

main()
```

Then `chmod +x bin/auth-turn-pam`.

Create `lib/pam_waiter.py`:

```python
"""The root PAM waiter: run by pam_exec just before pam_u2f in /etc/pam.d/polkit-1, it holds the key
check back while the polkit request's companion says "waiting", and obeys it. It decides nothing.

RUNS AS ROOT IN EVERY POLKIT AUTHENTICATION. pam_exec returns PAM_SUCCESS only for a clean exit 0,
and the line is `auth [success=1 default=ignore] pam_exec.so quiet quiet_log <waiter>`, so:

  exit 0  skip pam_u2f; the stack goes on to pam_unix, which fails at once on the cancelled
          request's closed socket. Reached from ONE line in main(), and only after
          decide() has seen the same answer twice: this helper's entry is cancelled or a tombstone,
          or this helper is not the newest one of its entry (an orphan), and exactly one entry
          lists it.
  exit 1  pam_u2f runs as it would without us: the entry says "turn", or any fallback, and every
          exception or return path. Missing, crashing or killed (SIGALRM keeps its default action,
          no handler) ends as PAM_SYSTEM_ERR, which `default=ignore` also treats as "run pam_u2f".

Skipping pam_u2f can only lead to a password prompt; it never grants anything.

It reads: /proc/self/cgroup (the agent's uid from the helper's unit name, which systemd sets from
the socket peer, not PAM_USER), the PAM file (our line must be followed directly by pam_u2f),
/proc/<pid>/stat, the user's runtime directory through directory fds (owner and mode 0700
checked, no symlinks; entries must be regular single-link files of the user, at most 4 KiB, at
most 256 names), and for the safety check /proc/locks, /proc/*/fd and sysfs. It writes nothing,
signals nothing and opens no device. It imports only the standard library and fido_locks, and is
installed root-owned with them under /usr/local/lib/omarchy-auth-prompts/ (install.py --system).
"""

from __future__ import annotations

import contextlib
import json
import math
import os
import re
import signal
import stat as stat_mod
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal, NoReturn, cast

import fido_locks

if TYPE_CHECKING:
    from collections.abc import Sequence

WAITER = "/usr/local/lib/omarchy-auth-prompts/bin/auth-turn-pam"
WAITER_LINE = f"auth      [success=1 default=ignore]  pam_exec.so quiet quiet_log {WAITER}"
# auth-turn-trial: the live pamtester check (a root-made PAM service and transient unit only).
SERVICES = frozenset({"polkit-1", "auth-turn-trial"})
MAX_ENTRIES = 256
MAX_BYTES = 4096
_ENTRY_NAME = re.compile(r"^[0-9]{1,12}\.json$")
_UNIT = re.compile(r"^(?P<prefix>polkit-agent-helper|auth-turn-trial)@(?P<nr>\d+)-(?:\d+-)?(?P<peer>\d+)(?:_\d+)?-"
                   r"(?P<uid>\d+)\.service$")

type Verdict = Literal["none", "wait", "turn", "skip", "release"]


class Refused(Exception):
    """The runtime directory or an entry is not what a companion writes: fall back."""


@dataclass(frozen=True)
class Config:
    proc: str = "/proc"
    run_user: str = "/run/user"
    pam_dir: str = "/etc/pam.d"
    service: str = "polkit-1"
    sys_hidraw: str = "/sys/class/hidraw"
    dev: str = "/dev"
    parent: int = 0               # 0: os.getppid(), the polkit helper
    poll: float = 0.1
    claim_wait: float = 2.0       # not listed by then: run pam_u2f
    safety_max: float = 2.0       # a root-only lock-free opener delays the release this long at most
    first_alarm: int = 90         # before the entry's deadline is known
    max_alarm: int = 600
    log: bool = True

    @classmethod
    def real(cls) -> Config:
        service = os.environ.get("PAM_SERVICE", "polkit-1")
        return cls(service=service if service in SERVICES else "polkit-1")


@dataclass(frozen=True)
class HelperUnit:
    nr: int      # the helper socket's connection counter
    peer: int    # the agent (our Quickshell)
    uid: int     # the agent's uid


@dataclass(frozen=True)
class Seen:
    """The part of a polkit entry the waiter reads (unknown fields are ignored)."""

    pid: int
    pid_start: int
    state: str
    cancelled: bool
    deadline: float
    helpers: tuple[tuple[int, int, int], ...]


def parse_helper_unit(cgroup_text: str, prefix: str = "polkit-agent-helper") -> HelperUnit | None:
    """polkit-agent-helper@<n>-[<socket cookie>-]<peer pid>[_<pidfd id>]-<uid>.service from a
    /proc/<pid>/cgroup text (systemd 261 writes the long form, older ones the short one). The
    pamtester trial runs in a transient auth-turn-trial@... unit named the same way."""
    for line in cgroup_text.splitlines():
        leaf = line.rsplit("/", 1)[-1].strip()
        m = _UNIT.match(leaf)
        if m and m["prefix"] == prefix:
            return HelperUnit(nr=int(m["nr"]), peer=int(m["peer"]), uid=int(m["uid"]))
    return None


def pam_fields(line: str) -> tuple[str, str, str, list[str]] | None:
    """(type, control, module, arguments) of one PAM line; None for blanks and comments."""
    text = line.split("#", 1)[0].strip()
    if not text:
        return None
    tokens = text.split()
    if len(tokens) < 3:
        return None
    if tokens[1].startswith("["):
        end = next((i for i in range(1, len(tokens)) if tokens[i].endswith("]")), None)
        if end is None or end + 1 >= len(tokens):
            return None
        control = " ".join(tokens[1 : end + 1])
        rest = tokens[end + 1 :]
    else:
        control = tokens[1]
        rest = tokens[2:]
    return tokens[0], control, rest[0], rest[1:]


def is_waiter_line(line: str) -> bool:
    return pam_fields(line) == pam_fields(WAITER_LINE)


def is_u2f_line(line: str) -> bool:
    f = pam_fields(line)
    return f is not None and f[0] in ("auth", "-auth") and f[2].rsplit("/", 1)[-1] == "pam_u2f.so"


def waiter_before_u2f(text: str) -> bool:
    """Our line is present and the next PAM line is pam_u2f (success=1 skips exactly that line)."""
    lines = [line for line in text.splitlines() if pam_fields(line) is not None]
    return any(is_waiter_line(line) and i + 1 < len(lines) and is_u2f_line(lines[i + 1])
               for i, line in enumerate(lines))


def _read_text(path: str, limit: int = 65536) -> str | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        return os.read(fd, limit).decode(errors="replace")
    except OSError:
        return None
    finally:
        os.close(fd)


def _start(proc: str, pid: int) -> int | None:
    """Start time (clock ticks) of a live, non-zombie process."""
    raw = _read_text(f"{proc}/{pid}/stat")
    if raw is None or ")" not in raw:
        return None
    fields = raw[raw.rindex(")") + 2 :].split()
    try:
        return None if fields[0] == "Z" else int(fields[19])
    except (IndexError, ValueError):
        return None


def _uid(proc: str, pid: int) -> int | None:
    for line in (_read_text(f"{proc}/{pid}/status") or "").splitlines():
        if line.startswith("Uid:"):
            with contextlib.suppress(IndexError, ValueError):
                return int(line.split()[1])
    return None


def _entry(data: bytes) -> Seen | None:
    try:
        d: object = json.loads(data)
    except ValueError:
        return None
    if not isinstance(d, dict):
        return None
    e = cast("dict[str, object]", d)
    if e.get("v") != 2 or e.get("kind") != "polkit":
        return None
    pid, start, state, cancelled, deadline, helpers = (
        e.get("pid"), e.get("pid_start"), e.get("state"), e.get("cancelled"), e.get("deadline"), e.get("helpers"))
    if type(pid) is not int or type(start) is not int or not isinstance(state, str) or type(cancelled) is not bool:
        return None
    if type(deadline) not in (int, float) or not isinstance(helpers, list):
        return None
    found: list[tuple[int, int, int]] = []
    for h in cast("list[object]", helpers):
        if not isinstance(h, list):
            return None
        items = cast("list[object]", h)
        if len(items) != 3 or not all(type(x) is int for x in items):
            return None
        found.append((cast("int", items[0]), cast("int", items[1]), cast("int", items[2])))
    return Seen(pid=pid, pid_start=start, state=state, cancelled=cancelled,
                deadline=float(cast("float", deadline)), helpers=tuple(found))


def open_turns(cfg: Config, uid: int) -> int | None:
    """An fd on <run_user>/<uid>/omarchy-auth-prompts/turns, both levels owned by `uid`, mode 0700,
    no symlinks. None while it does not exist yet; Refused when it is wrong."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        user = os.open(f"{cfg.run_user}/{uid}", flags)
    except OSError:
        return None
    try:
        fd = user
        for name in ("omarchy-auth-prompts", "turns"):
            try:
                nxt = os.open(name, flags, dir_fd=fd)
            except FileNotFoundError:
                return None
            except OSError as e:
                raise Refused(name) from e
            if fd != user:
                os.close(fd)
            fd = nxt
            st = os.fstat(fd)
            if not stat_mod.S_ISDIR(st.st_mode) or st.st_uid != uid or stat_mod.S_IMODE(st.st_mode) != 0o700:
                os.close(fd)
                raise Refused(name)
        return fd
    finally:
        os.close(user)


def read_entries(turns_fd: int, uid: int) -> list[Seen]:
    """The polkit entries in the turns directory, read relative to its fd."""
    with os.scandir(turns_fd) as it:
        names = [d.name for d in it]
    if len(names) > MAX_ENTRIES:
        raise Refused("too many names")
    found: list[Seen] = []
    for name in names:
        if not _ENTRY_NAME.match(name):
            continue
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=turns_fd)
        except FileNotFoundError:
            continue                      # replaced or removed between the listing and the open
        except OSError as e:
            raise Refused(name) from e
        try:
            st = os.fstat(fd)
            if (not stat_mod.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_nlink != 1
                    or st.st_size > MAX_BYTES):
                raise Refused(name)
            data = os.read(fd, MAX_BYTES + 1)
        finally:
            os.close(fd)
        if len(data) > MAX_BYTES:
            raise Refused(name)
        entry = _entry(data)
        if entry is not None:
            found.append(entry)
    return found


def current_key(helper: tuple[int, int, int]) -> tuple[int, int]:
    """The one rule for "the request's current helper", shared with the companion's claiming
    (turns.TurnList.claim_helpers): the newest by (start ticks, connection counter), so a restart
    of the helper socket (its counter back to 0) does not make the current helper an orphan."""
    return helper[1], helper[2]


def judge(entries: Sequence[Seen], me: tuple[int, int], proc: str) -> tuple[Verdict, Seen | None]:
    mine = [e for e in entries if any((pid, start) == me for pid, start, _ in e.helpers)]
    if not mine:
        return "none", None
    if len(mine) > 1:
        return "release", None
    e = mine[0]
    if e.cancelled or e.state == "done":
        return "skip", e
    newest = max(e.helpers, key=current_key)
    if (newest[0], newest[1]) != me:
        return "skip", e                  # an orphan: a wrong password or identity switch left it
    if _start(proc, e.pid) != e.pid_start:
        return "release", e               # the companion died without a tombstone
    if e.state == "turn":
        return "turn", e
    return "wait", e


def alarm_seconds(cfg: Config, deadline: float, now: float) -> int:
    """alarm(deadline - now + 15), at least 1 s and at most `max_alarm`. alarm() counts relative
    time, so a later wall-clock jump does not move it; it is armed again only when the entry's
    deadline changes."""
    return min(cfg.max_alarm, max(1, math.ceil(deadline - now + 15)))


def _set_alarm(cfg: Config, deadline: float) -> None:
    signal.alarm(alarm_seconds(cfg, deadline, time.time()))


def safety_check(cfg: Config, uid: int, skip: set[int]) -> None:
    """Root sees every process; the user's companion sees only the user's. A lock-free opener of
    the key that the user cannot see (another uid) delays the release by at most safety_max."""
    end = time.monotonic() + cfg.safety_max
    while time.monotonic() < end:
        nodes, _ = fido_locks.fido_nodes()
        if not nodes:
            return
        locking = {(pid, path) for pid, path, _ in fido_locks.parse_locks(nodes)}
        found, _ = fido_locks.openers(nodes, skip, locking)
        if not [o for o in found if not o["locked"] and _uid(cfg.proc, o["pid"]) != uid]:
            return
        time.sleep(cfg.poll)


def _log(cfg: Config, message: str) -> None:
    if not cfg.log:
        return
    with contextlib.suppress(Exception):
        import syslog

        syslog.openlog("auth-turn-pam", 0, syslog.LOG_AUTHPRIV)
        syslog.syslog(syslog.LOG_INFO, message)
        syslog.closelog()


def decide(cfg: Config) -> bool:
    """True only when pam_u2f must be skipped (seen twice); False runs pam_u2f."""
    signal.alarm(cfg.first_alarm)
    fido_locks.PROC, fido_locks.LOCKS_PATH = cfg.proc, f"{cfg.proc}/locks"
    fido_locks.SYSFS_HIDRAW, fido_locks.DEV_DIR = cfg.sys_hidraw, cfg.dev
    if not waiter_before_u2f(_read_text(f"{cfg.pam_dir}/{cfg.service}") or ""):
        _log(cfg, "pam_u2f is not right after our line: not waiting")
        return False
    prefix = "auth-turn-trial" if cfg.service == "auth-turn-trial" else "polkit-agent-helper"
    unit = parse_helper_unit(_read_text(f"{cfg.proc}/self/cgroup") or "", prefix)
    if unit is None:
        _log(cfg, "not in a polkit helper unit: not waiting")
        return False
    parent = cfg.parent or os.getppid()
    start = _start(cfg.proc, parent)
    if start is None:
        return False
    me = (parent, start)
    began = time.monotonic()
    turns_fd: int | None = None
    seen = False
    armed_for: float | None = None
    try:
        while True:
            if turns_fd is None:
                turns_fd = open_turns(cfg, unit.uid)
            entries = read_entries(turns_fd, unit.uid) if turns_fd is not None else []
            verdict, entry = judge(entries, me, cfg.proc)
            if verdict == "none" and seen and turns_fd is not None:
                verdict, entry = judge(read_entries(turns_fd, unit.uid), me, cfg.proc)
                if verdict == "none":
                    _log(cfg, "entry vanished: running pam_u2f")
                    return False
            if entry is not None:
                seen = True
                if entry.deadline != armed_for:
                    armed_for = entry.deadline
                    _set_alarm(cfg, entry.deadline)
            if verdict == "skip" and turns_fd is not None:
                again, _ = judge(read_entries(turns_fd, unit.uid), me, cfg.proc)
                if again == "skip":
                    _log(cfg, "request cancelled or superseded: skipping pam_u2f")
                    return True
            elif verdict == "turn":
                safety_check(cfg, unit.uid, {os.getpid(), parent})
                return False
            elif verdict == "release":
                _log(cfg, "ambiguous entry or companion gone: running pam_u2f")
                return False
            elif verdict == "none" and time.monotonic() - began >= cfg.claim_wait:
                _log(cfg, "no entry lists this helper: running pam_u2f")
                return False
            time.sleep(cfg.poll)
    except Refused as e:
        _log(cfg, f"runtime directory refused ({e}): running pam_u2f")
        return False
    finally:
        if turns_fd is not None:
            os.close(turns_fd)


def main(cfg: Config | None = None) -> NoReturn:
    try:
        if decide(cfg or Config.real()):
            os._exit(0)   # the only exit 0: skip pam_u2f
    except BaseException:  # every failure, signal exception or exit request runs pam_u2f
        pass
    os._exit(1)
```

Modify `pyproject.toml` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/pyproject.toml b/pyproject.toml
index 19f0e43..963679f 100644
--- a/pyproject.toml
+++ b/pyproject.toml
@@ -21,7 +21,7 @@ testpaths = ["tests"]
 [tool.ruff]
 target-version = "py314"
 # The Python entry points in bin/ have no .py suffix; they are thin, the logic is in lib/.
-extend-include = ["bin/yk-has-cred", "bin/auth-turn", "bin/omarchy-ssh-askpass"]
+extend-include = ["bin/yk-has-cred", "bin/auth-turn", "bin/omarchy-ssh-askpass", "bin/auth-turn-pam"]
 extend-exclude = [
     # Not in the gate, each for a reason (see README "Python and the gate"):
     "polkit-dialog/fido-wait-free.py",        # replaced by the PAM turn waiter in project C
```

- [ ] **Step 4: Run the tests and the gate**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_pam_waiter.py
make gate
make test
```

Expected: `make gate` clean; `make test`: `361 passed`, `153 model tests pass`, `77 askpass model tests pass`, `all passed`.

- [ ] **Step 5: Commit**

```bash
git add bin/auth-turn-pam lib/pam_waiter.py pyproject.toml tests/test_pam_waiter.py
git commit -q -m "C2 task 5: the root PAM waiter: obeys the entry, exit 0 from one line, dirfd reads, cgroup uid

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

---

### Task 6: key-use classification (`keyuse`): lock/open/waiting, ownership by process tree, externals

The external entries, computed at read time and never stored. A process using a FIDO node is
`lock` (holds the libfido2 flock), `open` (node open without the lock and not a libfido2 program:
browsers, ykman, python-fido2, unknown) or `waiting` (a libfido2 program with the node open and no
lock, or blocked on the flock: it queues behind whoever has it). Ownership follows the process
tree (review M2): everything under a live ssh entry's ssh (its helpers, `yk-has-cred`'s and the
gate's `fido2-token`, a ProxyJump inner ssh), every entry's `owners` and everything under them, and
the helpers listed by live polkit requests and tombstones (except a tombstone's helper that still
holds the lock: "a cancelled authorization"). Another uid's polkit helper is always `waiting`.
`unlisted_helpers()` is C1's polkit-helper check narrowed per helper (review M4).

`Look.busy()` (lock/open now) decides waiting; `Look.taken()` (lock/open that passed the debounce:
still there at the next scan) decides cancelling. `busy._counts` becomes public `busy.counts`.

v2: an unlisted helper of our own agent that holds the lock (a request without a companion, or one
cancelled while `pam_u2f` ran) is named "an earlier authorization" (system review m7). A process
whose fds cannot be read counts as free (spec Failures; the root waiter's safety check covers
it), now pinned by a test. `WAITER_COMM = "auth-turn-pam"` is used in Task 9 to see that a
helper's root waiter runs.

**Files:**
- Modify: `lib/busy.py`
- Create: `lib/keyuse.py`
- Test (create): `tests/test_keyuse.py`

**Interfaces:**
- Consumes: `turns.KeyBusy`, `turns.is_tombstone`, `turns.AnyEntry`; `pam_waiter.HelperUnit`, `pam_waiter.parse_helper_unit`; `names.*`; `ssh_args.destination`; `busy.polkit_helpers`; `fido_locks`; `procs.Table`.
- Produces (`keyuse`): `Use = Literal["lock", "open", "waiting"]`; `KeyUser(pid, start, comm, use, helper: HelperUnit | None = None)`; `External(pid, start, comm, use, name, long_name, browser=False)` with `.key_busy() -> KeyBusy` and `.as_json() -> dict[str, object]` (`{"kind": "external", "use", "pid", "comm", "name"}`); `CANCELLED_REQUEST`, `EARLIER_REQUEST`, `WAITER_COMM`; `key_users(table, exclude=frozenset()) -> list[KeyUser]`; `listed_helpers(table, entries) -> set[tuple[int, int]]`; `tombstone_helpers(entries)`; `ours(table, entries) -> frozenset[int]`; `externals(table, users, entries, uid) -> list[External]`; `unlisted_helpers(table, entries, uid) -> list[KeyBusy]`; `Debounce()` (callable on a list of `External`); `Look(table, users, externals, steady, unlisted)` with `.busy() -> list[KeyBusy]` and `.taken() -> list[KeyBusy]`; `look(entries, uid, *, debounce=None, exclude=frozenset()) -> Look`. `busy.counts(pid) -> bool`.

- [ ] **Step 1: Write the failing tests**

Create `tests/test_keyuse.py`:

```python
"""keyuse: lock/open/waiting, ownership by process tree, other-uid helpers, tombstones, debounce."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

import keyuse
import procs
import pytest

if TYPE_CHECKING:
    from pathlib import Path

    import turns
    from conftest import FakeSystem

FIDO = bytes([0x06, 0xD0, 0xF1, 0x09, 0x01])
UID = 1000
UNIT = "0::/system.slice/x/polkit-agent-helper@{nr}-81921-1139633_1113947-{uid}.service"


class World:
    """A fake key, /proc/locks and processes that count in test mode."""

    def __init__(self, fake: FakeSystem, tmp_path: Path) -> None:
        self.fake: FakeSystem = fake
        self.env: dict[str, str] = {"OMARCHY_AUTH_PROMPTS_RUNTIME": str(tmp_path / "rt")}
        self.node: Path = fake.hidraw("hidraw2", FIDO)
        self.locks: list[str] = []

    def proc(self, pid: int, comm: str, *, ppid: int = 1, start: int = 100, uid: int = UID,
             open_key: bool = False, cgroup: str = "0::/user.slice", argv: list[str] | None = None) -> None:
        self.fake.process(pid, comm, ppid=ppid, start_ticks=start, uid=uid, cgroup=cgroup, argv=argv,
                          fds={"5": self.node} if open_key else None, env=self.env)

    def lock(self, pid: int, *, waiting: bool = False) -> None:
        arrow = "-> " if waiting else ""
        self.locks.append(f"{len(self.locks) + 1}: {arrow}FLOCK ADVISORY WRITE {pid} {self.fake.lock_key(self.node)} 0 EOF")
        (self.fake.proc / "locks").write_text("\n".join(self.locks) + "\n")

    def externals(self, entries: list[turns.AnyEntry] | None = None) -> dict[int, tuple[str, str]]:
        found = keyuse.look(entries or [], UID).externals
        return {e.pid: (e.use, e.name) for e in found}


@pytest.fixture
def world(fake: FakeSystem, tmp_path: Path) -> World:
    return World(fake, tmp_path)


def ssh_entry(pid: int, start: int, owners: list[list[int]] | None = None) -> turns.Entry:
    e: turns.Entry = {"v": 1, "seq": 1, "kind": "ssh", "state": "active", "label": "root@h", "requester": "r",
                      "pid": pid, "pid_start": start}
    if owners is not None:
        e["owners"] = owners
    return e


def polkit_entry(helpers: list[list[int]], *, cancelled: bool = False, companion: int | None = None) -> turns.PolkitEntry:
    return {"v": 2, "seq": 2, "kind": "polkit", "state": "waiting", "label": "x", "requester": "r",
            "pid": companion or os.getpid(), "pid_start": 50, "agent": [1139633, 1], "links": None,
            "helpers": helpers, "since": 0.0, "deadline": 60.0, "cancelled": cancelled, "token": "t"}


def test_lock_open_and_waiting(world: World) -> None:
    world.proc(10, "ssh", argv=["ssh", "-p", "22", "old-tower"])
    world.proc(11, "ssh-sk-helper", ppid=10, open_key=True)
    world.lock(11)
    world.proc(20, "brave", open_key=True)
    world.proc(30, "fido2-token", open_key=True)                  # polite libfido2: retrying the lock
    world.proc(40, "systemd-cryptenroll", open_key=True)
    world.lock(40, waiting=True)
    world.proc(50, "ykman", open_key=True)
    assert world.externals() == {
        11: ("lock", "SSH login to old-tower"), 20: ("open", "Brave"), 30: ("waiting", "fido2-token"),
        40: ("waiting", "systemd-cryptenroll"), 50: ("open", "ykman")}


def test_unknown_programs_are_named_with_their_pid(world: World) -> None:
    world.proc(60, "bitwarden", open_key=True)
    [e] = keyuse.look([], UID).externals
    assert (e.use, e.name, e.long_name) == ("open", "bitwarden (pid 60)", "bitwarden (pid 60)")
    world.proc(61, "brave", open_key=True)
    assert keyuse.look([], UID).externals[1].long_name == "Brave (brave, pid 61)"


def test_everything_under_a_queued_ssh_is_ours(world: World) -> None:
    world.proc(902, "ssh", start=777)
    world.proc(903, "sh", ppid=902)
    world.proc(904, "yk-has-cred", ppid=903)
    world.proc(905, "fido2-token", ppid=904, open_key=True)
    world.lock(905)
    world.proc(906, "ssh-sk-helper", ppid=902, open_key=True)
    world.proc(907, "ssh", ppid=902, argv=["ssh", "-W", "[b]:22", "jump"])   # ProxyJump's inner ssh
    world.proc(908, "ssh-sk-helper", ppid=907, open_key=True)
    assert world.externals([ssh_entry(902, 777)]) == {}
    assert set(world.externals([ssh_entry(902, 778)])) == {905, 906, 908}   # another process: not ours


def test_owners_and_their_children_are_ours(world: World) -> None:
    world.proc(950, "auth-turn", start=800)                       # the watchdog, in its own session
    world.proc(951, "fido2-token", ppid=950, open_key=True)       # the wrong-PIN check
    world.lock(951)
    entry = ssh_entry(902, 777, owners=[[950, 800]])              # the ssh itself has ended
    assert world.externals([entry]) == {}
    assert world.externals([ssh_entry(902, 777)]) == {951: ("lock", "fido2-token")}


def test_polkit_helpers_by_entry_and_uid(world: World) -> None:
    world.proc(os.getpid(), "auth-turn", start=50)                # the companion
    world.proc(70, "polkit-agent-helper-1", uid=0, start=60, cgroup=UNIT.format(nr=41, uid=UID))
    world.lock(70)
    assert world.externals() == {70: ("lock", "an earlier authorization")}   # ours, but no request lists it
    assert world.externals([polkit_entry([[70, 60, 41]])]) == {}  # listed by a live request: ours
    world.proc(71, "polkit-agent-helper-1", uid=0, start=61, cgroup=UNIT.format(nr=42, uid=1001))
    world.lock(71)
    assert world.externals([polkit_entry([[70, 60, 41]])]) == {71: ("waiting", "polkit (uid 1001)")}


def test_a_tombstoned_helper_still_holding_the_lock_is_named(world: World) -> None:
    world.proc(70, "polkit-agent-helper-1", uid=0, start=60, cgroup=UNIT.format(nr=41, uid=UID))
    tomb = polkit_entry([[70, 60, 41]], cancelled=True)
    assert world.externals([tomb]) == {}                          # waiting in our waiter: ours
    world.lock(70)
    assert world.externals([tomb]) == {70: ("lock", "a cancelled authorization")}


def test_a_dead_companions_helper_is_not_represented(world: World) -> None:
    world.proc(70, "polkit-agent-helper-1", uid=0, start=60, cgroup=UNIT.format(nr=41, uid=UID))
    world.lock(70)
    orphaned = polkit_entry([[70, 60, 41]], companion=4242)       # no such companion
    assert world.externals([orphaned]) == {70: ("lock", "an earlier authorization")}
    table = procs.scan()
    assert [b.name for b in keyuse.unlisted_helpers(table, [orphaned], UID)] == ["a polkit request"]


def test_unlisted_helpers(world: World) -> None:
    world.proc(os.getpid(), "auth-turn", start=50)
    world.proc(70, "polkit-agent-helper-1", uid=0, start=60, cgroup=UNIT.format(nr=41, uid=UID))
    world.proc(71, "polkit-agent-helper-1", uid=0, start=61, cgroup=UNIT.format(nr=42, uid=1001))
    table = procs.scan()
    assert [b.long_name for b in keyuse.unlisted_helpers(table, [], UID)] == \
        ["a polkit request (polkit-agent-he, pid 70)"]
    assert keyuse.unlisted_helpers(table, [polkit_entry([[70, 60, 41]])], UID) == []
    tomb = polkit_entry([[70, 60, 41]], cancelled=True, companion=4242)
    assert keyuse.unlisted_helpers(table, [tomb], UID) == []      # a tombstone still represents it


def test_busy_is_lock_and_open_only(world: World) -> None:
    world.proc(20, "brave", open_key=True)
    world.proc(30, "fido2-token", open_key=True)
    assert [b.name for b in keyuse.look([], UID).busy()] == ["Brave"]
    assert keyuse.look([], UID).busy()[0].browser


def test_debounce_ignores_an_open_seen_once_for_cancelling_only(world: World) -> None:
    debounce = keyuse.Debounce()
    world.proc(20, "brave", open_key=True)
    first = keyuse.look([], UID, debounce=debounce)
    assert first.steady == ()                                    # first sight: cancels nothing
    assert [b.name for b in first.busy()] == ["Brave"]           # but nobody starts on it
    assert first.taken() == []
    assert [e.pid for e in keyuse.look([], UID, debounce=debounce).steady] == [20]
    world.proc(11, "ssh-sk-helper", open_key=True)
    world.lock(11)
    assert {e.pid for e in keyuse.look([], UID, debounce=debounce).steady} == {11, 20}  # a lock at once


def test_other_tests_processes_do_not_count(fake: FakeSystem, world: World) -> None:
    fake.process(20, "brave", fds={"5": world.node})               # no test runtime in its environment
    assert world.externals() == {}


def test_no_fido_node_no_scan(fake: FakeSystem, tmp_path: Path) -> None:
    fake.process(20, "brave", env={"OMARCHY_AUTH_PROMPTS_RUNTIME": str(tmp_path / "rt")})
    assert keyuse.look([], UID).users == ()


def test_every_fido_node_counts_and_a_keyboard_never_does(world: World, fake: FakeSystem) -> None:
    second = fake.hidraw("hidraw5", FIDO)                      # a second key plugged in while waiting
    keyboard = fake.hidraw("hidraw0", bytes([0x05, 0x01, 0x09, 0x06]))
    fake.process(20, "brave", fds={"5": second}, env=world.env)
    fake.process(21, "ykman", fds={"5": keyboard}, env=world.env)
    assert world.externals() == {20: ("open", "Brave")}


def test_an_unreadable_process_counts_as_free(world: World, fake: FakeSystem) -> None:
    """Spec Failures: what the user-side scan cannot read is treated as free (the root waiter's
    safety check covers root-only openers)."""
    world.proc(60, "fwupd", uid=0, open_key=True)
    (fake.proc / "60" / "fd").chmod(0)
    try:
        assert world.externals() == {}
    finally:
        (fake.proc / "60" / "fd").chmod(0o755)
```

- [ ] **Step 2: Run them to see them fail**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_keyuse.py
```

Expected: FAIL — `ModuleNotFoundError: No module named 'keyuse'`.

- [ ] **Step 3: Implement**

Modify `lib/busy.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/lib/busy.py b/lib/busy.py
index a13fee8..f9f1280 100644
--- a/lib/busy.py
+++ b/lib/busy.py
@@ -16,7 +16,7 @@ POLKIT_COMMS = frozenset({"polkit-agent-he", "polkit-agent-helper-1"})  # comm i
 SK_HELPER_COMM = "ssh-sk-helper"
 
 
-def _counts(pid: int) -> bool:
+def counts(pid: int) -> bool:
     if not settings.test_mode():
         return True
     return procs.environ_value(pid, settings.RUNTIME_VAR) == str(settings.runtime_dir())
@@ -25,7 +25,7 @@ def _counts(pid: int) -> bool:
 def polkit_helpers(table: procs.Table, uid: int) -> list[procs.Proc]:
     found: list[procs.Proc] = []
     for p in table.procs.values():
-        if p.comm not in POLKIT_COMMS or p.state == "Z" or not _counts(p.pid):
+        if p.comm not in POLKIT_COMMS or p.state == "Z" or not counts(p.pid):
             continue
         cg = procs.cgroup(p.pid)
         if "polkit-agent-helper@" in cg and cg.endswith(".service"):
@@ -39,7 +39,7 @@ def polkit_helpers(table: procs.Table, uid: int) -> list[procs.Proc]:
 def sk_helpers(table: procs.Table, uid: int, exclude: set[int]) -> list[procs.Proc]:
     return [p for p in table.procs.values()
             if p.comm == SK_HELPER_COMM and p.state != "Z" and p.pid not in exclude
-            and procs.uid(p.pid) == uid and _counts(p.pid)]
+            and procs.uid(p.pid) == uid and counts(p.pid)]
 
 
 def for_ssh(uid: int, ssh_pid: int) -> bool:
```

Create `lib/keyuse.py`:

```python
"""Who uses the security key outside the turn list: the external entries, computed at read time.

The scan opens nothing. It reads the FIDO hidraw nodes from sysfs, the libfido2 flocks from
/proc/locks and the fd links of the processes this user may read. Each process using a key is:

  lock     it holds the flock (libfido2 takes it before talking to the key);
  open     it has a node open without the lock and is not a libfido2 program: a browser's
           WebAuthn request, ykman, python-fido2, anything unknown. This is the kind that wedges
           the key when it talks over someone else;
  waiting  a libfido2 program (names.is_libfido2) with a node open and no lock, or blocked on the
           flock: it is queueing on the lock behind whoever has it. It blocks nobody.

Ours, not external: a live ssh entry's ssh and every process under it (its ssh-sk-helpers, the
gate's and yk-has-cred's fido2-token reads, a ProxyJump's inner ssh), each entry's `owners` and
everything under them (the gate, the watchdog and its fido2-token), and the helpers that a live
polkit entry lists. A tombstoned request's helper is ours too, except while it still holds the
flock (cancelled after pam_u2f started): the key really is busy then, and it is named as "a
cancelled authorization". A polkit helper of another uid is always "waiting": it cannot use the
key without this user's touch, so it never holds anyone back or cancels anything.

In test mode only the test's own processes count (busy.counts), like busy.py.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal

import busy
import fido_locks
import names
import procs
import ssh_args
from pam_waiter import HelperUnit, parse_helper_unit
from turns import KeyBusy, is_tombstone

if TYPE_CHECKING:
    from collections.abc import Sequence

    from turns import AnyEntry

type Use = Literal["lock", "open", "waiting"]
CANCELLED_REQUEST = "a cancelled authorization"
EARLIER_REQUEST = "an earlier authorization"
WAITER_COMM = "auth-turn-pam"    # the root PAM waiter, a child of its helper while it waits


@dataclass(frozen=True)
class KeyUser:
    pid: int
    start: int
    comm: str
    use: Use
    helper: HelperUnit | None = None   # a polkit helper's unit: agent pid, uid, counter


@dataclass(frozen=True)
class External:
    pid: int
    start: int
    comm: str
    use: Use
    name: str
    long_name: str
    browser: bool = False

    def key_busy(self) -> KeyBusy:
        return KeyBusy(name=self.name, long_name=self.long_name, browser=self.browser)

    def as_json(self) -> dict[str, object]:
        return {"kind": "external", "use": self.use, "pid": self.pid, "comm": self.comm, "name": self.long_name}


def key_users(table: procs.Table, exclude: frozenset[int] = frozenset()) -> list[KeyUser]:
    """Every readable process using a FIDO node, classified (this process is never one)."""
    nodes, _ = fido_locks.fido_nodes()
    if not nodes:
        return []
    locks = fido_locks.parse_locks(nodes)
    locking = {(pid, path) for pid, path, _ in locks}
    found: dict[int, Use] = {}
    for pid, _path, waiting in locks:
        if not waiting:
            found[pid] = "lock"
    for pid, _path, waiting in locks:
        if waiting:
            found.setdefault(pid, "waiting")
    openers, _ = fido_locks.openers(nodes, exclude | {os.getpid()}, locking)
    for o in openers:
        found.setdefault(o["pid"], "waiting" if names.is_libfido2(o["comm"]) else "open")
    users: list[KeyUser] = []
    for pid, use in sorted(found.items()):
        p = table.live(pid)
        if p is None or pid in exclude or pid == os.getpid() or not busy.counts(pid):
            continue
        unit = parse_helper_unit(procs.cgroup(pid)) if p.comm == names.POLKIT_HELPER else None
        users.append(KeyUser(pid=pid, start=p.start, comm=p.comm, use=use, helper=unit))
    return users


def _alive(table: procs.Table, pid: int, start: int) -> bool:
    p = table.live(pid)
    return p is not None and p.start == start


def _polkit_counts(table: procs.Table, e: AnyEntry) -> bool:
    """A polkit entry whose helpers are represented: its companion lives, or it is a tombstone."""
    return e["kind"] == "polkit" and (is_tombstone(e) or _alive(table, e["pid"], e["pid_start"]))


def listed_helpers(table: procs.Table, entries: Sequence[AnyEntry]) -> set[tuple[int, int]]:
    """(pid, start) of the helpers live polkit requests and tombstones list."""
    return {(pid, start) for e in entries if e["kind"] == "polkit" and _polkit_counts(table, e)
            for pid, start, _ in e["helpers"]}


def tombstone_helpers(entries: Sequence[AnyEntry]) -> set[tuple[int, int]]:
    return {(pid, start) for e in entries if e["kind"] == "polkit" and is_tombstone(e)
            for pid, start, _ in e["helpers"]}


def ours(table: procs.Table, entries: Sequence[AnyEntry]) -> frozenset[int]:
    """Processes that belong to an entry (see the module docstring)."""
    roots: set[int] = set()
    for e in entries:
        if e["kind"] == "polkit":
            if _polkit_counts(table, e):
                roots |= {pid for pid, start, _ in e["helpers"] if _alive(table, pid, start)}
            continue
        if e["kind"] == "ssh" and _alive(table, e["pid"], e["pid_start"]):
            roots.add(e["pid"])
        roots |= {pid for pid, start in e.get("owners", []) if _alive(table, pid, start)}
    found = set(roots)
    for pid in roots:
        found |= table.descendants(pid)
    return frozenset(found)


def _serves(table: procs.Table, pid: int) -> str:
    """The login an ssh-sk-helper signs for: "SSH login to <destination>" from its ssh's arguments."""
    p = table.live(pid)
    parent = table.live(p.ppid) if p is not None else None
    if parent is None or parent.comm != "ssh":
        return ""
    dest = ssh_args.destination(procs.cmdline(parent.pid))
    return f"SSH login to {dest}" if dest else ""


def externals(table: procs.Table, users: Sequence[KeyUser], entries: Sequence[AnyEntry],
              uid: int) -> list[External]:
    mine = ours(table, entries)
    tombs = tombstone_helpers(entries)
    found: list[External] = []
    for u in users:
        cancelled = (u.pid, u.start) in tombs and u.use == "lock"
        if u.pid in mine and not cancelled:
            continue
        use: Use = u.use
        helper_uid = u.helper.uid if u.helper is not None else None
        if helper_uid is not None and helper_uid != uid:
            use = "waiting"
        if cancelled:
            short, long = CANCELLED_REQUEST, f"{CANCELLED_REQUEST} ({u.comm}, pid {u.pid})"
        elif u.helper is not None and helper_uid == uid and u.use == "lock":
            # Our agent's helper on the key that no live request lists: a request without a companion,
            # or one cancelled while pam_u2f ran (it keeps the key until the touch times out).
            short, long = EARLIER_REQUEST, f"{EARLIER_REQUEST} ({u.comm}, pid {u.pid})"
        else:
            serves = _serves(table, u.pid) if u.comm == names.SK_HELPER else ""
            short = names.short(u.comm, u.pid, helper_uid=helper_uid, own_uid=uid, serves=serves)
            long = names.long(u.comm, u.pid, helper_uid=helper_uid, own_uid=uid, serves=serves)
        found.append(External(pid=u.pid, start=u.start, comm=u.comm, use=use, name=short, long_name=long,
                              browser=u.comm in names.BROWSERS))
    return found


def unlisted_helpers(table: procs.Table, entries: Sequence[AnyEntry], uid: int) -> list[KeyBusy]:
    """This user's polkit helpers that no live request or tombstone lists: a request whose companion
    is not running (old plugin, shell down) or not yet started. They hold back ssh and pkexec."""
    listed = listed_helpers(table, entries)
    return [KeyBusy(name="a polkit request", long_name=f"a polkit request (polkit-agent-he, pid {p.pid})")
            for p in busy.polkit_helpers(table, uid) if (p.pid, p.start) not in listed]


@dataclass
class Debounce:
    """For cancelling only: an open shorter than one scan is ignored unless it is still there at
    the next scan (device enumeration opens every node for milliseconds); a lock counts at once.
    Waiting never uses it: an open seen now holds a request back for one more poll at most."""

    previous: set[tuple[int, int, Use]] = field(default_factory=set[tuple[int, int, Use]])

    def __call__(self, found: Sequence[External]) -> list[External]:
        now: set[tuple[int, int, Use]] = {(e.pid, e.start, e.use) for e in found}
        keep = [e for e in found if e.use == "lock" or (e.pid, e.start, e.use) in self.previous]
        self.previous = now
        return keep


@dataclass(frozen=True)
class Look:
    """One scan, for one decision."""

    table: procs.Table
    users: tuple[KeyUser, ...]
    externals: tuple[External, ...]        # everything seen in this scan
    steady: tuple[External, ...]           # those that passed the debounce (all, without one)
    unlisted: tuple[KeyBusy, ...]

    def busy(self) -> list[KeyBusy]:
        """What keeps the key from being free now: `lock` and `open` users (`waiting` ones queue)."""
        return [e.key_busy() for e in self.externals if e.use in ("lock", "open")]

    def taken(self) -> list[KeyBusy]:
        """`lock` and `open` users that are really there (debounced): only these cancel a request."""
        return [e.key_busy() for e in self.steady if e.use in ("lock", "open")]


def look(entries: Sequence[AnyEntry], uid: int, *, debounce: Debounce | None = None,
         exclude: frozenset[int] = frozenset()) -> Look:
    table = procs.scan()
    users = key_users(table, exclude)
    found = externals(table, users, entries, uid)
    return Look(table=table, users=tuple(users), externals=tuple(found),
                steady=tuple(debounce(found) if debounce else found),
                unlisted=tuple(unlisted_helpers(table, entries, uid)))
```

- [ ] **Step 4: Run the tests and the gate**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_keyuse.py
make gate
make test
```

Expected: `make gate` clean; `make test`: `375 passed`, `153 model tests pass`, `77 askpass model tests pass`, `all passed`.

- [ ] **Step 5: Commit**

```bash
git add lib/busy.py lib/keyuse.py tests/test_keyuse.py
git commit -q -m "C2 task 6: key-use classification: lock/open/waiting, ownership by process tree, externals

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

---

### Task 7: notifications (`events.send/dismiss`, `notices`) and `auth-turn cancel`

Omarchy draws no notification buttons: a left click runs the `--exec` argv, a right click
dismisses, non-critical toasts expire within 30 s, and only the shell's IPC removes a toast. So a
waiting notification is critical (it never expires), is posted as `omarchy-action` (that app name,
not the urgency, is what Omarchy shows during Do Not Disturb: `NotificationLogic.js:118-122`; a test
pins the flag), carries a fixed token in its summary (dismissed with `omarchy-shell notifications
dismiss <token>`), and a click runs `auth-turn cancel --seq N --start <pid_start>`, which only marks
a still-waiting entry of that very process (`TurnList.request_cancel`); the entry's owner (gate,
companion, `auth-turn wait`) does the cancelling.

v2 (controller ruling 6; reviews F6, m3, m4): no `-r` ids at all — Omarchy's ids start over with
every shell, so a kept id could replace another program's toast; a changed text is taken down by
token and posted again. A dismiss is retried (3 attempts) until the shell answers `ok`/`none`; each
posted token leaves a marker (`<runtime>/notices/<token>`, the owner's pid and start time) until its
dismiss is confirmed, and `notices.sweep()` (run by every companion, gate and `auth-turn wait` at
start) dismisses the toasts of owners that died — critical toasts survive a shell restart. The
Omarchy tools get `OMARCHY_PATH` and `XDG_RUNTIME_DIR` even from a scrubbed environment. A toast
posted once is always dismissed, whatever later sends did. `events` stays the one notifier:
`record()` (log only), `event()` (log and notify, also as `omarchy-action`), `send()`, `dismiss()`.
All wording lives in `notices`, including the terminal lines the gate and `pkexec-queued` print.

v3 (re-review N5): a dismiss follows any send that was *attempted* (a send can time out after the
toast landed); `close(wait=False)` dismisses in a background thread, so a hung shell IPC never holds
up the companion's loop, and the next send (or `join()`) waits for it first, so a late dismiss
never takes down a newer toast with the same token; `sweep` drops markers older than a day and
tries at most 20 dismisses per start.

**Files:**
- Modify: `lib/auth_turn_cli.py`
- Modify: `lib/events.py`
- Create: `lib/notices.py`
- Test (create): `tests/test_notices.py`

**Interfaces:**
- Consumes: `settings.tool("notify"|"omarchy-shell")`, `settings.seconds("notice_grace")`, `settings.runtime_dir()`, `textutil`, `procs.stat/alive`, `turns` types, `TurnList.request_cancel`.
- Produces:
  - `events.APP_NAME = "omarchy-action"`; `events.record(kind, action, requester, detail="") -> dict[str, str]`; `events.send(summary, body, *, urgency="normal", click: Sequence[str] = ()) -> int | None`; `events.dismiss(token: str) -> bool` (True when the shell answered).
  - `notices`: `WORD`, `REPLUG`, `new_token() -> str`, `ordinal(place) -> str`, `span(seconds) -> str`, `action(entry) -> str`, `describe(entry) -> str`, `blocker(v: Verdict) -> str`, `gate_line(label, v) -> str`, `pkexec_line(v) -> str`, `waiting_summary(entry, place) -> str`, `waiting_body(entry, v) -> str`, `limit_summary(entry, v, waited) -> str`, `taken_summary(entry, name) -> str`, `wrong_pin_summary(retries) -> str`, `MARKER_MAX_AGE`, `SWEEP_MAX`, `sweep(alive=procs.alive, now=time.time)`, `WaitingNotice(token, click, *, grace=None, send=events.send, dismiss=events.dismiss, sleep=time.sleep)` with `.update(waited, summary, body)`, `.close(*, wait=True)`, `.join(timeout=16.0)`, attribute `.attempted`.
  - CLI: `auth-turn cancel --seq N --start S` (0: cancel requested; 1: it has its turn, has ended, or is another process's).

- [ ] **Step 1: Write the failing tests**

Create `tests/test_notices.py`:

```python
"""notices and events.send/dismiss: wording, critical toasts with a fixed token, click to cancel."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

import events
import notices
import procs
import pytest
import turns

if TYPE_CHECKING:
    from collections.abc import Sequence

BRAVE = turns.KeyBusy("Brave", "Brave (brave, pid 4120)", browser=True)
TOKEN = turns.KeyBusy("fido2-token", "fido2-token (fido2-token, pid 7)")
BIN = Path(__file__).resolve().parent.parent / "bin" / "auth-turn"


def ssh(seq: int = 4, label: str = "ntw@office-tower-omarchy") -> turns.Entry:
    return {"v": 1, "seq": seq, "kind": "ssh", "state": "waiting", "label": label,
            "requester": "claude (pid 4711) in foot", "pid": 1, "pid_start": 1, "token": "auth-7f3a"}


def polkit() -> turns.PolkitEntry:
    return {"v": 2, "seq": 9, "kind": "polkit", "state": "waiting", "label": "Authorize running '/usr/bin/true'",
            "requester": "bash (pid 9120) in foot", "pid": 1, "pid_start": 1, "agent": [1, 1], "links": None,
            "helpers": [], "since": 0.0, "deadline": 60.0, "cancelled": False, "token": "auth-0b1c"}


@pytest.mark.parametrize(("place", "text"), [(1, "next in line"), (2, "2nd in line"), (3, "3rd in line"),
                                             (4, "4th in line"), (11, "11th in line"), (22, "22nd in line")])
def test_ordinal(place: int, text: str) -> None:
    assert notices.ordinal(place) == text


def test_waiting_wording() -> None:
    v = turns.Verdict(ready=False, place=2, busy=BRAVE)
    assert notices.waiting_summary(polkit(), 2) == "Authorization waiting · 2nd in line · auth-0b1c"
    assert notices.waiting_summary(ssh(), 1) == "SSH login waiting · next in line · auth-7f3a"
    assert notices.waiting_body(polkit(), v) == (
        "Authorize running '/usr/bin/true' — your security key is in use by Brave. "
        "Finish or close Brave's security-key window. Click to cancel.")
    assert notices.waiting_body(ssh(), turns.Verdict(ready=False, place=1, busy=TOKEN)) == (
        "SSH login to ntw@office-tower-omarchy — your security key is in use by fido2-token. "
        "Wait for fido2-token to finish, or close it. Click to cancel.")
    behind = turns.Verdict(ready=False, place=2, ahead=ssh(3, "root@old-tower"))
    assert notices.waiting_body(polkit(), behind) == (
        "Authorize running '/usr/bin/true' — waiting for SSH login to root@old-tower "
        "(claude (pid 4711) in foot) to finish. Click to cancel.")
    assert notices.blocker(behind) == "SSH login to root@old-tower (claude (pid 4711) in foot)"
    assert notices.blocker(turns.Verdict(ready=False, place=1, busy=BRAVE)) == "Brave (brave, pid 4120)"


def test_result_wording() -> None:
    v = turns.Verdict(ready=False, place=1, busy=BRAVE)
    assert notices.limit_summary(polkit(), v, 60) == "Authorization cancelled: Brave had your security key for 60 s"
    assert notices.limit_summary(ssh(), v, 120) == "SSH login cancelled: Brave had your security key for 2 min"
    behind = turns.Verdict(ready=False, place=2, ahead=ssh(3))
    assert notices.limit_summary(polkit(), behind, 60) == \
        "Authorization cancelled: SSH login to ntw@office-tower-omarchy kept its turn for 60 s"
    assert notices.taken_summary(polkit(), "Brave") == \
        "Authorization cancelled: Brave opened your security key — run it again when Brave is done"
    assert notices.taken_summary(ssh(), "Brave").startswith("SSH login cancelled: Brave opened")
    assert notices.wrong_pin_summary(7) == "Wrong PIN for your security key: 7 tries left"
    assert notices.wrong_pin_summary(1) == "Wrong PIN for your security key: 1 try left"


def test_token_is_short_and_unique() -> None:
    tokens = {notices.new_token() for _ in range(50)}
    assert all(t.startswith("auth-") and len(t) == 9 for t in tokens)
    assert len(tokens) > 40


class Toasts:
    def __init__(self) -> None:
        self.sent: list[tuple[str, str, str, list[str]]] = []
        self.dismissed: list[str] = []
        self.ok: list[bool] = []          # send results to play back (default: all succeed)
        self.confirm: list[bool] = []     # dismiss answers to play back (default: confirmed)

    def send(self, summary: str, body: str, *, urgency: str = "normal", click: Sequence[str] = ()) -> int | None:
        self.sent.append((summary, body, urgency, list(click)))
        return 42 if (self.ok.pop(0) if self.ok else True) else None

    def dismiss(self, token: str) -> bool:
        self.dismissed.append(token)
        return self.confirm.pop(0) if self.confirm else True


def no_sleep(_: float) -> None:
    pass


def notice(t: Toasts, token: str = "auth-7f3a", grace: float = 1.5) -> notices.WaitingNotice:
    return notices.WaitingNotice(token, ["auth-turn", "cancel", "--seq", "4", "--start", "1"], grace=grace,
                                 send=t.send, dismiss=t.dismiss, sleep=no_sleep)


def test_waiting_notice_grace_replace_and_close(tmp_path: Path) -> None:
    t = Toasts()
    n = notice(t)
    n.update(1.0, "s1", "b1")
    assert t.sent == []                                           # within the grace
    n.update(1.6, "s1", "b1")
    assert (tmp_path / "rt/notices/auth-7f3a").read_text().split()[0] == str(os.getpid())   # a marker
    n.update(1.9, "s1", "b1")                                     # unchanged: not re-sent
    n.update(2.5, "s2", "b1")                                     # place changed: taken down, posted again
    assert [(s, u) for s, _, u, _ in t.sent] == [("s1", "critical"), ("s2", "critical")]
    assert t.sent[0][3] == ["auth-turn", "cancel", "--seq", "4", "--start", "1"]
    assert t.dismissed == ["auth-7f3a"]
    n.close()
    assert t.dismissed == ["auth-7f3a", "auth-7f3a"]
    assert not (tmp_path / "rt/notices/auth-7f3a").exists()       # confirmed: marker gone
    n.close()
    assert len(t.dismissed) == 2                                   # once


def test_a_turn_within_the_grace_never_posts_or_dismisses() -> None:
    t = Toasts()
    n = notice(t, "auth-1")
    n.update(0.5, "s", "b")
    n.close()
    assert (t.sent, t.dismissed) == ([], [])


def test_a_failed_send_is_logged_once_and_a_posted_toast_still_goes(tmp_path: Path) -> None:
    """Plan review F6: posted, then a send failed, then posted again: the toast is dismissed."""
    t = Toasts()
    t.ok = [True, False, True]
    n = notice(t, "auth-1", grace=0)
    n.update(0, "s", "b")
    n.update(1, "s2", "b")
    n.update(2, "s3", "b")
    lines = (tmp_path / "state/events.log").read_text().splitlines()
    assert [json.loads(x)["kind"] for x in lines] == ["notify-failed"]
    t.dismissed.clear()
    n.close()
    assert t.dismissed == ["auth-1"]


def test_a_dismiss_is_retried_until_confirmed_then_left_to_the_sweep(tmp_path: Path) -> None:
    t = Toasts()
    n = notice(t, "auth-2", grace=0)
    n.update(0, "s", "b")
    t.confirm = [False, True]
    n.close()
    assert t.dismissed == ["auth-2", "auth-2"]
    assert not (tmp_path / "rt/notices/auth-2").exists()
    n2 = notice(t, "auth-3", grace=0)
    n2.update(0, "s", "b")
    t.confirm = [False, False, False]
    n2.close()
    assert (tmp_path / "rt/notices/auth-3").exists()              # unconfirmed: the marker stays


def test_sweep_dismisses_the_toasts_of_dead_waiters(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log = stub(tmp_path, "shell", "ok")
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SHELL", str(tmp_path / "shell"))
    markers = tmp_path / "rt/notices"
    markers.mkdir(parents=True)
    (markers / "auth-dead").write_text("4242 1")
    me = procs.stat(os.getpid())
    assert me is not None
    (markers / "auth-live").write_text(f"{os.getpid()} {me.start}")
    notices.sweep()
    assert log.read_text().splitlines() == ["notifications", "dismiss", "auth-dead"]
    assert sorted(m.name for m in markers.iterdir()) == ["auth-live"]


def stub(tmp_path: Path, name: str, out: str) -> Path:
    log = tmp_path / f"{name}.log"
    script = tmp_path / name
    script.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" >> {log}\nenv >> {log}.env\nprintf "{out}"\n')
    script.chmod(0o755)
    return log


def test_send_as_omarchy_action_critical_with_a_click_and_no_replace_id(tmp_path: Path,
                                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    log = stub(tmp_path, "notify", "17\\n")
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(tmp_path / "notify"))
    assert events.send("S <b>", "B\x07", urgency="critical", click=["auth-turn", "cancel"]) == 17
    args = log.read_text().splitlines()
    assert args == ["--app-name", "omarchy-action", "-p", "-u", "critical", "S <b>", "B", "--exec",
                    "auth-turn", "cancel"]
    assert "-r" not in args


def test_send_without_a_stub_or_with_garbage_returns_none(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert events.send("s", "b") is None                          # test mode, no stub: nothing runs
    stub(tmp_path, "notify", "oops")
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(tmp_path / "notify"))
    assert events.send("s", "b") is None


def test_dismiss_by_token_with_omarchy_path_and_its_answer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log = stub(tmp_path, "shell", "ok")
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SHELL", str(tmp_path / "shell"))
    monkeypatch.delenv("OMARCHY_PATH", raising=False)
    assert events.dismiss("auth-7f3a") is True
    assert events.dismiss("") is True
    assert log.read_text().splitlines() == ["notifications", "dismiss", "auth-7f3a"]
    assert "OMARCHY_PATH=/usr/share/omarchy" in (tmp_path / "shell.log.env").read_text().splitlines()
    stub(tmp_path, "shell", "Traceback")
    assert events.dismiss("auth-7f3a") is False                   # not confirmed: retry later


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(BIN), *args], capture_output=True, text=True, check=False, timeout=30)


def test_cancel_command_only_while_waiting(tmp_path: Path) -> None:
    tl = turns.TurnList()
    e = tl.register("ssh", os.getpid(), "root@h", "x")
    assert run("cancel", "--seq", str(e["seq"]), "--start", str(e["pid_start"] + 1)).returncode == 1
    assert run("cancel", "--seq", str(e["seq"]), "--start", str(e["pid_start"])).returncode == 0
    entry = tl.get(e["seq"])
    assert entry is not None
    assert entry.get("cancel_requested") is True
    tl.update(e["seq"], state="active")
    f = tl.register("ssh", os.getpid(), "root@h", "x")
    tl.update(f["seq"], state="active")
    assert run("cancel", "--seq", str(f["seq"]), "--start", str(f["pid_start"])).returncode == 1


def test_a_result_without_a_requester_reads_cleanly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log = stub(tmp_path, "notify", "")
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(tmp_path / "notify"))
    events.event("polkit-limit", "Authorization cancelled: Brave had your security key for 60 s",
                 "Authentication is needed to restart 'x.service'", "", wait=True)
    assert log.read_text().splitlines()[-1] == "Authentication is needed to restart 'x.service'."


def test_a_send_that_timed_out_is_still_dismissed(tmp_path: Path) -> None:
    """Rereview N5: busctl can time out after the toast landed; the dismiss follows any attempt."""
    t = Toasts()
    t.ok = [False]
    n = notice(t, "auth-4", grace=0)
    n.update(0, "s", "b")
    n.close()
    assert t.dismissed == ["auth-4"]
    assert not (tmp_path / "rt/notices/auth-4").exists()


def test_a_background_close_never_takes_down_a_newer_toast(tmp_path: Path) -> None:
    t = Toasts()
    n = notice(t, "auth-5", grace=0)
    n.update(0, "s", "b")
    n.close(wait=False)                                           # the companion's loop goes on
    n.update(1, "s2", "b")                                        # waits for that dismiss first
    assert t.dismissed == ["auth-5"]
    assert [x[0] for x in t.sent] == ["s", "s2"]
    n.close(wait=False)
    n.join()
    assert t.dismissed == ["auth-5", "auth-5"]


def test_sweep_drops_old_markers_and_caps_its_work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log = stub(tmp_path, "shell", "Traceback")                    # a shell that never confirms
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SHELL", str(tmp_path / "shell"))
    markers = tmp_path / "rt/notices"
    markers.mkdir(parents=True)
    old = markers / "auth-old0"
    old.write_text("4242 1")
    os.utime(old, (0, 0))
    for i in range(notices.SWEEP_MAX + 5):
        (markers / f"auth-{i:04x}").write_text("4242 1")
    notices.sweep()
    assert not old.exists()                                       # a day old: dropped, not dismissed
    assert len(log.read_text().splitlines()) == 3 * notices.SWEEP_MAX   # "notifications dismiss <t>" each
    assert len(list(markers.iterdir())) == notices.SWEEP_MAX + 5  # unconfirmed: kept for later
```

- [ ] **Step 2: Run them to see them fail**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_notices.py
```

Expected: FAIL — `ModuleNotFoundError: No module named 'notices'`.

- [ ] **Step 3: Implement**

Modify `lib/auth_turn_cli.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/lib/auth_turn_cli.py b/lib/auth_turn_cli.py
index 1028ff6..c62ed10 100644
--- a/lib/auth_turn_cli.py
+++ b/lib/auth_turn_cli.py
@@ -5,6 +5,7 @@
   mark SEQ --state S         waiting | active | locked
   release SEQ
   list [--json]              entries in order (and whether a polkit helper is live)
+  cancel --seq N --start S   a waiting notification's click: cancel N if it still waits
   ssh-gate LABEL HOST PORT   the Match exec gate (always exits 1)
   watchdog SEQ PID START     started by the gate, detached
   self-test                  exercise the list in a temporary directory (the installer runs it)
@@ -57,6 +58,9 @@ def _parser() -> argparse.ArgumentParser:
     wd.add_argument("seq", type=int)
     wd.add_argument("pid", type=int)
     wd.add_argument("start", type=int)
+    c = sub.add_parser("cancel")
+    c.add_argument("--seq", type=int, required=True)
+    c.add_argument("--start", type=int, required=True)
     sub.add_parser("self-test")
     return p
 
@@ -129,6 +133,12 @@ def main(argv: list[str]) -> int:
     if cmd == "release":
         tl.remove(args.seq)
         return 0
+    if cmd == "cancel":
+        if tl.request_cancel(args.seq, args.start):
+            print("auth-turn: cancel requested")
+            return 0
+        print("auth-turn: nothing to cancel (it has its turn, or has ended)", file=sys.stderr)
+        return 1
     if cmd == "list":
         entries = tl.snapshot()
         if args.json:
```

Replace `lib/events.py` with (most of it changes; the whole file is clearer than a diff):

```python
"""The one notifier: events.log lines, result notifications naming who asked, and the waiting
notifications' low-level send and dismiss (lib/notices.py words and times them).

Omarchy's notifications draw no buttons: a left click runs the `--exec` command, a right click
dismisses, non-critical toasts expire within 30 s, and a sender cannot close a toast; only the
shell's IPC (`omarchy-shell notifications dismiss <summary substring>`) takes one down."""

from __future__ import annotations

import datetime
import json
import os
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

import settings
from textutil import clean, markup_escape

if TYPE_CHECKING:
    from collections.abc import Sequence


APP_NAME = "omarchy-action"   # Omarchy shows this app's toasts in Do Not Disturb (NotificationLogic.js)


def _session_env() -> dict[str, str]:
    """The environment the Omarchy tools need, even from a scrubbed one (an agent's pkexec-queued):
    omarchy-shell refuses to run without OMARCHY_PATH, busctl --user needs XDG_RUNTIME_DIR."""
    env = dict(os.environ)
    env.setdefault("OMARCHY_PATH", "/usr/share/omarchy")
    env.setdefault("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
    return env


def record(kind: str, action: str, requester: str, detail: str = "") -> dict[str, str]:
    """One line in events.log (no notification)."""
    line = {"time": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
            "kind": kind, "action": clean(action), "requester": clean(requester),
            "detail": clean(detail, 300)}
    try:
        d = settings.state_dir()
        d.mkdir(parents=True, exist_ok=True)
        with (d / "events.log").open("a") as fh:
            fh.write(json.dumps(line) + "\n")
    except OSError:
        pass
    return line


def event(kind: str, summary: str, action: str, requester: str, detail: str = "",
          urgency: str = "normal", *, wait: bool = False) -> None:
    """Log and notify. `wait` waits for the notifier (tests); normally it runs detached."""
    line = record(kind, action, requester, detail)
    notify = settings.tool("notify")
    if notify is None or not Path(notify).exists():
        return
    body = f"{line['action']}, requested by {line['requester']}." if line["requester"] else f"{line['action']}."
    if line["detail"]:
        body += f" {line['detail']}"
    try:
        proc = subprocess.Popen([notify, "--app-name", APP_NAME, "-u", urgency, clean(summary, 80),
                                 markup_escape(body)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, start_new_session=True, env=_session_env())
        if wait:
            proc.wait(timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        pass


def send(summary: str, body: str, *, urgency: str = "normal", click: Sequence[str] = ()) -> int | None:
    """Post one notification; its id, or None if it could not be sent. Always as `omarchy-action`
    (that app name, not the urgency, is what Omarchy shows during Do Not Disturb); critical
    urgency only keeps it from expiring. No `-r`: ids start over with every shell, so a kept id
    could replace another program's toast. `click` is the command a left click runs (separate
    words, never a shell string)."""
    notify = settings.tool("notify")
    if notify is None or not Path(notify).exists():
        return None
    argv = [notify, "--app-name", APP_NAME, "-p", "-u", urgency, clean(summary, 120), markup_escape(clean(body, 400))]
    if click:
        argv += ["--exec", *click]
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=5, check=False,
                              stdin=subprocess.DEVNULL, env=_session_env())
    except (OSError, subprocess.TimeoutExpired):
        return None
    out = done.stdout.strip()
    return int(out) if done.returncode == 0 and out.isdigit() else None


def dismiss(token: str) -> bool:
    """Take down every toast whose summary contains `token` (the shell's IPC; a sender's
    CloseNotification leaves Omarchy's toast on screen). True when the shell answered (`ok`, or
    `none` when no such toast is up); False when it could not be asked (retry later)."""
    shell = settings.tool("omarchy-shell")
    if shell is None or not token or not Path(shell).exists():
        return True
    try:
        done = subprocess.run([shell, "notifications", "dismiss", token], capture_output=True, text=True,
                              timeout=5, check=False, stdin=subprocess.DEVNULL, env=_session_env())
    except (OSError, subprocess.TimeoutExpired):
        return False
    return done.returncode == 0 and done.stdout.strip() in ("ok", "none")
```

Create `lib/notices.py`:

```python
"""Waiting notifications: their wording, and one toast per waiting request.

A toast appears after `notice_grace` seconds of waiting, is critical (it never expires; the app
name `omarchy-action` is what shows it in Do Not Disturb), carries the entry's fixed token in its
summary (so `omarchy-shell notifications dismiss <token>` finds it whatever the place in line says,
also after a shell restart), is replaced when the place or the blocker changes, and is dismissed at
the turn, at the end and at a cancel. A left click runs
`auth-turn cancel --seq N --start <pid_start>`, which cancels only while the entry still waits.
Results (limit, mid-request, wrong PIN) go through events.event at normal urgency.
"""

from __future__ import annotations

import contextlib
import os
import secrets
import threading
import time
from typing import TYPE_CHECKING

import events
import procs
import settings

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from pathlib import Path

    from turns import AnyEntry, Verdict

WORD = {"polkit": "Authorization", "pkexec": "Authorization", "ssh": "SSH login"}
REPLUG = "Three wrong PINs in a row: unplug and replug the key before the next try."


def new_token() -> str:
    return f"auth-{secrets.token_hex(2)}"


def ordinal(place: int) -> str:
    """1 -> "next in line", 2 -> "2nd in line", 11 -> "11th in line"."""
    if place <= 1:
        return "next in line"
    suffix = "th" if 10 <= place % 100 <= 20 else {1: "st", 2: "nd", 3: "rd"}.get(place % 10, "th")
    return f"{place}{suffix} in line"


def span(seconds: float) -> str:
    """60 -> "60 s", 120 -> "2 min"."""
    return f"{round(seconds)} s" if seconds < 120 else f"{round(seconds / 60)} min"


def action(entry: AnyEntry) -> str:
    """What the request does, as the user knows it."""
    return f"SSH login to {entry['label']}" if entry["kind"] == "ssh" else entry["label"]


def describe(entry: AnyEntry) -> str:
    return f"{action(entry)} ({entry['requester']})" if entry["requester"] else action(entry)


def blocker(v: Verdict) -> str:
    """The long form, for the companion's blockedBy and the terminal line."""
    if v.busy is not None:
        return v.busy.long_name
    return describe(v.ahead) if v.ahead is not None else ""


def gate_line(label: str, v: Verdict) -> str:
    """The ssh terminal's line while the gate waits."""
    if v.busy is not None:
        return f"auth-turn: ssh {label} waits: security key in use by {v.busy.name}"
    return f"auth-turn: ssh {label} waits for {describe(v.ahead) if v.ahead is not None else 'its turn'}"


def pkexec_line(v: Verdict) -> str:
    """pkexec-queued's terminal line while it waits."""
    if v.busy is not None:
        return f"pkexec-queued: waiting: security key in use by {v.busy.name} (Ctrl-C to cancel)"
    what = v.ahead["label"] if v.ahead is not None else "its turn"
    return f"pkexec-queued: waiting for another authentication to finish: {what}"


def waiting_summary(entry: AnyEntry, place: int) -> str:
    return f"{WORD[entry['kind']]} waiting · {ordinal(place)} · {entry.get('token', '')}".rstrip(" ·")


def waiting_body(entry: AnyEntry, v: Verdict) -> str:
    if v.busy is not None:
        name = v.busy.name
        hint = (f"Finish or close {name}'s security-key window." if v.busy.browser
                else f"Wait for {name} to finish, or close it.")
        return f"{action(entry)} — your security key is in use by {name}. {hint} Click to cancel."
    if v.ahead is not None:
        return f"{action(entry)} — waiting for {describe(v.ahead)} to finish. Click to cancel."
    return f"{action(entry)} — waiting for its turn. Click to cancel."


def limit_summary(entry: AnyEntry, v: Verdict, waited: float) -> str:
    word = WORD[entry["kind"]]
    if v.busy is not None:
        return f"{word} cancelled: {v.busy.name} had your security key for {span(waited)}"
    if v.ahead is not None:
        return f"{word} cancelled: {action(v.ahead)} kept its turn for {span(waited)}"
    return f"{word} cancelled after {span(waited)}"


def taken_summary(entry: AnyEntry, name: str) -> str:
    return f"{WORD[entry['kind']]} cancelled: {name} opened your security key — run it again when {name} is done"


def wrong_pin_summary(retries: int) -> str:
    return f"Wrong PIN for your security key: {retries} {'try' if retries == 1 else 'tries'} left"


def _markers() -> Path:
    return settings.runtime_dir() / "notices"


MARKER_MAX_AGE = 24 * 3600      # a marker older than this is dropped (its toast is long gone)
SWEEP_MAX = 20                  # dismisses tried per sweep, so a shell that never confirms costs little


def sweep(alive: Callable[[int, int], bool] = procs.alive, now: Callable[[], float] = time.time) -> None:
    """Dismiss the toasts of waiters that died without taking theirs down (a companion SIGKILLed by
    a plugin reload, a killed gate): each posted token leaves a marker naming its process until
    its dismiss was confirmed. Critical toasts survive a shell restart, so this is their only way
    out besides a right click. Markers older than a day are dropped; at most SWEEP_MAX dismisses
    per sweep."""
    try:
        markers = sorted(_markers().iterdir())
    except OSError:
        return
    tried = 0
    for marker in markers:
        try:
            pid, start = (int(x) for x in marker.read_text().split())
            age = now() - marker.stat().st_mtime
        except (OSError, ValueError):
            pid, start, age = 0, 0, 0.0
        if (pid and alive(pid, start)) or not marker.name.startswith("auth-"):
            continue
        if age > MARKER_MAX_AGE:
            marker.unlink(missing_ok=True)
            continue
        if tried >= SWEEP_MAX:
            continue
        tried += 1
        if events.dismiss(marker.name):
            marker.unlink(missing_ok=True)


class WaitingNotice:
    """One request's waiting toast: posted after the grace, replaced (dismissed by its token, then
    posted again) when its text changes, dismissed at the turn, the end or a cancel. A send that
    failed may still have posted (a timeout after the toast landed), so a dismiss follows any
    attempt. A dismiss is retried until the shell confirms it; until then a marker lets a later
    `sweep` finish it. `close(wait=False)` dismisses in the background, so a hung shell never
    holds up the caller; the next send (or `join`) waits for it first, so a late dismiss never
    takes down a newer toast with the same token."""

    def __init__(self, token: str, click: Sequence[str], *, grace: float | None = None,
                 send: Callable[..., int | None] = events.send,
                 dismiss: Callable[[str], bool] = events.dismiss,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        self.token: str = token
        self.click: list[str] = list(click)
        self.grace: float = settings.seconds("notice_grace") if grace is None else grace
        self.send: Callable[..., int | None] = send
        self.dismiss: Callable[[str], bool] = dismiss
        self.sleep: Callable[[float], None] = sleep
        self.shown: tuple[str, str] | None = None
        self.attempted: bool = False    # a send was tried: a toast may be up
        self.failed: bool = False       # a send failed (logged once)
        self._pending: list[threading.Thread] = []

    def _mark(self) -> None:
        me = procs.stat(os.getpid())
        with contextlib.suppress(OSError):
            _markers().mkdir(mode=0o700, parents=True, exist_ok=True)
            (_markers() / self.token).write_text(f"{os.getpid()} {me.start if me else 0}")

    def _take_down(self, attempts: int = 3) -> bool:
        for attempt in range(attempts):
            if self.dismiss(self.token):
                with contextlib.suppress(OSError):
                    (_markers() / self.token).unlink(missing_ok=True)
                return True
            if attempt < attempts - 1:
                self.sleep(0.2)
        return False

    def join(self, timeout: float = 16.0) -> None:
        """Wait for background dismisses (at the end of the process, before any new send)."""
        for t in self._pending:
            t.join(timeout)
        self._pending = [t for t in self._pending if t.is_alive()]

    def update(self, waited: float, summary: str, body: str) -> None:
        """Called on every poll while waiting; posts once the grace is over, then only on change."""
        if waited < self.grace or (summary, body) == self.shown:
            return
        self.join()
        if self.attempted:
            self._take_down(attempts=1)
        self.shown = (summary, body)
        if not self.attempted:
            self._mark()
        self.attempted = True
        if self.send(summary, body, urgency="critical", click=self.click) is None:
            if not self.failed:
                events.record("notify-failed", summary, "", "the waiting notification could not be sent")
            self.failed = True

    def close(self, *, wait: bool = True) -> None:
        """At the turn, the end or a cancel: take the toast down if a send was ever tried."""
        if self.attempted:
            if wait:
                self._take_down()
            else:
                t = threading.Thread(target=self._take_down, daemon=True)
                t.start()
                self._pending.append(t)
        self.shown = None
        self.attempted = False
```

- [ ] **Step 4: Run the tests and the gate**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_notices.py
make gate
make test
```

Expected: `make gate` clean; `make test`: `397 passed`, `153 model tests pass`, `77 askpass model tests pass`, `all passed`.

- [ ] **Step 5: Commit**

```bash
git add lib/auth_turn_cli.py lib/events.py lib/notices.py tests/test_notices.py
git commit -q -m "C2 task 7: critical waiting notifications with a fixed token, click to cancel; one notifier

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

---

### Task 8: the PAM file as text (`pam_edit`) and the machine checks (`system_checks`)

Pure functions and read-only checks the companion and the installer share. `pam_edit` checks the
preconditions (exactly one `pam_u2f` auth line, with `cue`; a `pam_unix` auth line; our line absent
or exactly ours and directly above `pam_u2f`), inserts our line directly above `pam_u2f`, removes
exactly our line (never a backup restore, which would undo Omarchy's later `sed` edits), checks the
post-conditions, and notes a module that talks to the user before the key (`pam_fprintd`, which
Omarchy's fingerprint setup puts on top: the card then always shows; system review m6).

`system_checks.may_hide(text, local, agent)` decides whether a card may stay hidden at all: the
waiter installed right above `pam_u2f` with `cue`, no talking module first, **the running
Quickshell is the patched build** (controller ruling 7; reviews M2, F-14: the package version is on
the allowlist, the agent started after that package's `%INSTALLDATE%`, and `/proc/<agent>/exe` is
not `… (deleted)`), and the helper unit's sandbox still lets the waiter see the turn list
(`systemctl show polkit-agent-helper@0-0-0-0.service`: `ProtectHome` read-only or no — pam-u2f's
drop-in — `ProtectControlGroups` yes or no, `ProtectProc` default; reviews F10, m5). v3 (re-review N7): the start-time comparison allows 2 s (`/proc/stat`'s btime is truncated to whole
seconds); the unsafe direction rests on `exe … (deleted)` and the version anyway.

**Files:**
- Create: `lib/pam_edit.py`
- Create: `lib/system_checks.py`
- Test (create): `tests/test_pam_edit.py`

**Interfaces:**
- Consumes: `pam_waiter.WAITER_LINE/is_u2f_line/is_waiter_line/pam_fields/waiter_before_u2f`; `settings.file`, `settings.tool("systemctl")`; `procs.stat/scan/uid/PROC`; `busy.counts`.
- Produces:
  - `pam_edit`: `MARK`, `TALKERS`, `PamState(u2f: int, cue: bool, unix: bool, ours: int, foreign: int, adjacent: bool, talker_first: bool = False)`, `analyse(text) -> PamState`, `install_problems(state) -> list[str]`, `insert(text) -> str`, `remove(text) -> str`, `after_install_problems(text) -> list[str]`, `after_remove_problems(text) -> list[str]`.
  - `system_checks`: `PATCHED_QUICKSHELL = frozenset({"0.3.1-1.1"})`, `quickshell_version(local=None)`, `quickshell_patched(local=None)`, `quickshell_install_time(local=None) -> int | None`, `process_start_time(pid) -> float | None`, `START_TOLERANCE = 2.0`, `agent_problem(agent, local=None) -> str`, `quickshell_agents() -> list[int]`, `SANDBOX_WANTED`, `helper_sandbox_problems() -> list[str]`, `pam_text()`, `helper_setuid() -> bool | None`, `helper_socket_active() -> bool`, `may_hide(text=None, local=None, agent=None) -> tuple[bool, str]`.

- [ ] **Step 1: Write the failing tests**

Create `tests/test_pam_edit.py`:

```python
"""pam_edit and system_checks: preconditions, insert above pam_u2f, line-only removal, may_hide."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

import pam_edit
import pytest
import system_checks
from conftest import systemctl_stub
from pam_waiter import WAITER_LINE

if TYPE_CHECKING:
    from pathlib import Path

    from conftest import FakeSystem

TOWER = ("auth      sufficient pam_u2f.so cue authfile=/etc/fido2/fido2\nauth      required pam_unix.so\n\n"
         "account   required pam_unix.so\npassword  required pam_unix.so\nsession   required pam_unix.so\n")
# What omarchy-setup-security-fingerprint puts on top (the clamshell gate, then pam_fprintd).
FINGERPRINT = ("auth      [success=1 default=ignore] pam_exec.so quiet /usr/bin/omarchy-hw-laptop-closed\n"
               "auth      sufficient pam_fprintd.so\n" + TOWER)


def test_insert_directly_above_pam_u2f_and_remove_only_our_line() -> None:
    for original in (TOWER, FINGERPRINT):
        assert pam_edit.install_problems(pam_edit.analyse(original)) == []
        new = pam_edit.insert(original)
        assert new.count(WAITER_LINE) == 1
        assert new.index(WAITER_LINE) < new.index("pam_u2f.so")
        assert pam_edit.after_install_problems(new) == []
        assert pam_edit.insert(new) == new                       # already there: unchanged
        assert pam_edit.install_problems(pam_edit.analyse(new)) == []
        assert pam_edit.remove(new) == original
        assert pam_edit.after_remove_problems(original) == []


def test_removal_keeps_later_omarchy_edits() -> None:
    installed = pam_edit.insert(TOWER)
    edited = "auth      sufficient pam_fprintd.so\n" + installed       # omarchy-setup-security-fingerprint
    assert pam_edit.remove(edited) == "auth      sufficient pam_fprintd.so\n" + TOWER


@pytest.mark.parametrize(("text", "problem"), [
    ("auth required pam_unix.so\n", "expected exactly one pam_u2f auth line, found 0"),
    (TOWER.replace("pam_u2f.so cue", "pam_u2f.so"), "the pam_u2f line has no `cue`"),
    ("auth sufficient pam_u2f.so cue\nauth sufficient pam_u2f.so cue\nauth required pam_unix.so\n",
     "expected exactly one pam_u2f auth line, found 2"),
    ("auth sufficient pam_u2f.so cue\n", "no pam_unix auth line"),
    (TOWER.replace("auth      sufficient", f"{WAITER_LINE.replace('quiet_log ', '')}\nauth      sufficient"),
     "a line naming auth-turn-pam that is not exactly ours"),
    (f"{WAITER_LINE}\nauth optional pam_exec.so /x\n{TOWER}", "our line is there but not directly above pam_u2f"),
])
def test_install_preconditions(text: str, problem: str) -> None:
    assert any(p.startswith(problem) for p in pam_edit.install_problems(pam_edit.analyse(text)))


def test_post_conditions() -> None:
    assert pam_edit.after_install_problems("") == ["the file is empty", "pam_unix is missing",
                                                   "our line is not directly above pam_u2f"]
    assert pam_edit.after_remove_problems(pam_edit.insert(TOWER)) == ["a line of ours is still there"]


def pacman(tmp_path: Path, version: str, installed: int = 1_000) -> Path:
    local = tmp_path / "local"
    for d in local.glob("quickshell-*"):
        for f in d.iterdir():
            f.unlink()
        d.rmdir()
    (local / f"quickshell-{version}").mkdir(parents=True)
    (local / f"quickshell-{version}" / "desc").write_text(f"%NAME%\nquickshell\n\n%INSTALLDATE%\n{installed}\n")
    (local / "quickshell-git-r1-1").mkdir(exist_ok=True)       # another package's name
    return local


def agent(fake: FakeSystem, *, started_ticks: int, deleted: bool = False, btime: int = 0) -> int:
    """A running Quickshell in the fake /proc: boot time `btime`, started `started_ticks` after boot."""
    (fake.proc / "stat").write_text(f"cpu  1 2 3\nbtime {btime}\n")
    fake.process(1171075, "quickshell", start_ticks=started_ticks)
    exe = fake.proc / "1171075" / "exe"
    exe.unlink(missing_ok=True)
    exe.symlink_to("/usr/bin/quickshell (deleted)" if deleted else "/usr/bin/quickshell")
    return 1171075


def test_quickshell_version_from_the_pacman_database(tmp_path: Path) -> None:
    assert system_checks.quickshell_version(pacman(tmp_path, "0.3.1-1.1")) == "0.3.1-1.1"
    assert system_checks.quickshell_patched(tmp_path / "local")
    assert system_checks.quickshell_install_time(tmp_path / "local") == 1_000
    assert system_checks.quickshell_version(tmp_path / "nothing") is None


def test_quickshell_update_is_not_patched(tmp_path: Path) -> None:
    assert not system_checks.quickshell_patched(pacman(tmp_path, "0.3.2-1"))


def test_the_running_agent_must_be_the_patched_build(fake: FakeSystem, tmp_path: Path) -> None:
    """Plan review M2/F-14: the package on disk is not the shell that runs."""
    hz = os.sysconf("SC_CLK_TCK")
    local = pacman(tmp_path, "0.3.1-1.1", installed=1_000)
    pid = agent(fake, started_ticks=1_100 * hz)                  # started after the install
    assert system_checks.agent_problem(pid, local) == ""
    pid = agent(fake, started_ticks=999 * hz)                    # btime's truncation: within 2 s
    assert system_checks.agent_problem(pid, local) == ""
    pid = agent(fake, started_ticks=900 * hz)                    # still the old binary
    assert "started before the patched build" in system_checks.agent_problem(pid, local)
    pid = agent(fake, started_ticks=1_100 * hz, deleted=True)    # replaced on disk since
    assert "replaced" in system_checks.agent_problem(pid, local)
    pacman(tmp_path, "0.3.2-1", installed=2_000)
    assert "not the patched build" in system_checks.agent_problem(pid, local)


def test_may_hide(fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    systemctl_stub(tmp_path, monkeypatch)
    local = pacman(tmp_path, "0.3.1-1.1")
    pid = agent(fake, started_ticks=1_100 * os.sysconf("SC_CLK_TCK"))
    installed = pam_edit.insert(TOWER)
    assert system_checks.may_hide(installed, local, pid) == (True, "")
    assert system_checks.may_hide(TOWER, local, pid) == (False, "the PAM waiter is not installed")
    assert system_checks.may_hide(installed.replace(" cue", ""), local, pid) == (False, "pam_u2f has no cue")
    assert system_checks.may_hide(pam_edit.insert(FINGERPRINT), local, pid)[1].startswith("a module that talks")
    pacman(tmp_path, "0.3.2-1")
    assert system_checks.may_hide(installed, local, pid) == (False, "Quickshell 0.3.2-1 is not the patched build")


def test_may_hide_needs_the_helper_sandbox_the_waiter_relies_on(fake: FakeSystem, tmp_path: Path,
                                                                monkeypatch: pytest.MonkeyPatch) -> None:
    """Plan review F10/m5: without pam-u2f's drop-in (ProtectHome=yes) the waiter cannot see /run/user."""
    systemctl_stub(tmp_path, monkeypatch, protect_home="yes")
    local = pacman(tmp_path, "0.3.1-1.1")
    pid = agent(fake, started_ticks=1_100 * os.sysconf("SC_CLK_TCK"))
    hide, why = system_checks.may_hide(pam_edit.insert(TOWER), local, pid)
    assert not hide
    assert why.startswith("polkit helper unit: ProtectHome=yes")
    assert system_checks.helper_sandbox_problems()[0].startswith("polkit helper unit: ProtectHome=yes")


def test_may_hide_reads_the_test_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert system_checks.may_hide()[0] is False                  # test mode: no system file is read
    systemctl_stub(tmp_path, monkeypatch)
    pam = tmp_path / "polkit-1"
    pam.write_text(pam_edit.insert(TOWER))
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_PAM_FILE", str(pam))
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_PACMAN_LOCAL", str(pacman(tmp_path, "0.3.1-1.1")))
    assert system_checks.may_hide() == (True, "")


def test_talking_modules_before_the_key() -> None:
    assert pam_edit.analyse(pam_edit.insert(FINGERPRINT)).talker_first
    assert not pam_edit.analyse(pam_edit.insert(TOWER)).talker_first
    after = pam_edit.insert(TOWER).replace("auth      required pam_unix.so", "auth sufficient pam_fprintd.so\nauth      required pam_unix.so")
    assert not pam_edit.analyse(after).talker_first             # after the key: it does not matter


def test_helper_checks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    helper = tmp_path / "polkit-agent-helper-1"
    helper.touch()
    helper.chmod(0o755)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_POLKIT_HELPER", str(helper))
    assert system_checks.helper_setuid() is False
    helper.chmod(0o4755)
    assert system_checks.helper_setuid() is True
    assert system_checks.helper_socket_active() is False         # no systemctl stub
    assert system_checks.helper_sandbox_problems() == ["cannot read the polkit helper unit (no systemctl)"]
    systemctl_stub(tmp_path, monkeypatch)
    assert system_checks.helper_socket_active() is True
    assert system_checks.helper_sandbox_problems() == []
```

- [ ] **Step 2: Run them to see them fail**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_pam_edit.py
```

Expected: FAIL — `ModuleNotFoundError: No module named 'pam_edit'`.

- [ ] **Step 3: Implement**

Create `lib/pam_edit.py`:

```python
"""/etc/pam.d/polkit-1 as text: what install.py --system checks, inserts and removes (pure).

Our line goes directly above the one pam_u2f line: `[success=1 default=ignore]` skips exactly the
next line. No package owns the file and Omarchy's setup/remove scripts edit it with sed, so the
edit is a single inserted line and uninstall removes exactly that line (a backup restore would
undo Omarchy's later edits).
"""

from __future__ import annotations

from dataclasses import dataclass

from pam_waiter import (
    WAITER_LINE,
    is_u2f_line,
    is_waiter_line,
    pam_fields,
    waiter_before_u2f,
)

MARK = "auth-turn-pam"
# Modules that talk to the user (the card shows at once) before the key is reached: with one of
# them above our line a request never waits hidden (Omarchy's fingerprint setup puts pam_fprintd
# at the top of the file).
TALKERS = frozenset({"pam_fprintd.so"})


@dataclass(frozen=True)
class PamState:
    u2f: int            # active pam_u2f auth lines
    cue: bool           # the pam_u2f line has `cue` (pam_u2f speaks before the key blinks)
    unix: bool          # an active pam_unix auth line
    ours: int           # lines that are exactly ours
    foreign: int        # other active lines naming auth-turn-pam (an edited copy of ours)
    adjacent: bool      # ours directly followed by pam_u2f
    talker_first: bool = False   # a module that talks to the user runs before pam_u2f (and ours)


def analyse(text: str) -> PamState:
    u2f = [f for line in text.splitlines() if is_u2f_line(line) and (f := pam_fields(line)) is not None]
    active = [line for line in text.splitlines() if pam_fields(line) is not None]
    before_key: list[str] = []
    for line in active:
        if is_u2f_line(line) or is_waiter_line(line):
            break
        before_key.append(line)
    return PamState(
        talker_first=any((f := pam_fields(line)) is not None and f[0] in ("auth", "-auth")
                         and f[2].rsplit("/", 1)[-1] in TALKERS for line in before_key),
        u2f=len(u2f),
        cue=len(u2f) == 1 and "cue" in u2f[0][3],
        unix=any((f := pam_fields(line)) is not None and f[0] == "auth" and f[2].endswith("pam_unix.so")
                 for line in active),
        ours=sum(is_waiter_line(line) for line in active),
        foreign=sum(MARK in line and not is_waiter_line(line) for line in active),
        adjacent=waiter_before_u2f(text))


def install_problems(state: PamState) -> list[str]:
    """Why our line cannot go in (an empty list: it can)."""
    found: list[str] = []
    if state.u2f != 1:
        found.append(f"expected exactly one pam_u2f auth line, found {state.u2f}")
    elif not state.cue:
        found.append("the pam_u2f line has no `cue`: a hidden card would not be shown before the key blinks")
    if not state.unix:
        found.append("no pam_unix auth line")
    if state.foreign:
        found.append("a line naming auth-turn-pam that is not exactly ours")
    if state.ours > 1 or (state.ours == 1 and not state.adjacent):
        found.append("our line is there but not directly above pam_u2f (pam_u2f set up again? run "
                     "install.py uninstall --system, then install --system)")
    return found


def insert(text: str) -> str:
    """Our line directly above the pam_u2f line (unchanged when it is already there)."""
    if analyse(text).adjacent:
        return text
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    for line in lines:
        if is_u2f_line(line):
            out.append(WAITER_LINE + "\n")
        out.append(line)
    return "".join(out)


def remove(text: str) -> str:
    """Every line that is exactly ours, removed; nothing else changes."""
    return "".join(line for line in text.splitlines(keepends=True) if not is_waiter_line(line))


def after_install_problems(text: str) -> list[str]:
    s = analyse(text)
    found = [] if text.strip() else ["the file is empty"]
    if not s.unix:
        found.append("pam_unix is missing")
    if not (s.ours == 1 and s.adjacent):
        found.append("our line is not directly above pam_u2f")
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

Create `lib/system_checks.py`:

```python
"""Read-only facts about the machine that decide whether a polkit card may hide, and whether
install.py --system may install: the patched Quickshell (installed AND running), the socket-
activated helper and its sandbox (the waiter must see /run/user and its own cgroup), the PAM file.
"""

from __future__ import annotations

import os
import re
import stat as stat_mod
import subprocess
from pathlib import Path

import busy
import pam_edit
import procs
import settings

# Quickshell builds carrying the local polkit queue fix (handoffs/2026-10-05-quickshell-polkit-
# queue-patch.md). The next official release replaces it on a normal update: cards then stop hiding.
PATCHED_QUICKSHELL = frozenset({"0.3.1-1.1"})
_QS_DIR = re.compile(r"^quickshell-(\d[^/]*)$")


def quickshell_version(local: Path | None = None) -> str | None:
    """The installed quickshell's version, from pacman's local database (no subprocess)."""
    root = local if local is not None else settings.file("pacman-local")
    try:
        for d in sorted(root.iterdir()):
            m = _QS_DIR.match(d.name)
            if m and (d / "desc").is_file():
                return m.group(1)
    except OSError:
        return None
    return None


def quickshell_patched(local: Path | None = None) -> bool:
    return quickshell_version(local) in PATCHED_QUICKSHELL


def quickshell_install_time(local: Path | None = None) -> int | None:
    """%INSTALLDATE% (epoch seconds) of the installed quickshell package."""
    root = local if local is not None else settings.file("pacman-local")
    version = quickshell_version(local)
    if version is None:
        return None
    try:
        lines = (root / f"quickshell-{version}" / "desc").read_text().splitlines()
        return int(lines[lines.index("%INSTALLDATE%") + 1])
    except (OSError, ValueError, IndexError):
        return None


def process_start_time(pid: int) -> float | None:
    """When a process started, in epoch seconds (boot time plus its start ticks)."""
    p = procs.stat(pid)
    try:
        btime = next(int(line.split()[1]) for line in (Path(procs.PROC) / "stat").read_text().splitlines()
                     if line.startswith("btime "))
    except (OSError, StopIteration, ValueError, IndexError):
        return None
    return None if p is None else btime + p.start / os.sysconf("SC_CLK_TCK")


START_TOLERANCE = 2.0


def agent_problem(agent: int, local: Path | None = None) -> str:
    """Why the running Quickshell `agent` may not be the patched build ("" when it is): the
    installed package must be on the allowlist, the agent started after that package was
    installed, and its binary not replaced since (/proc/<pid>/exe "… (deleted)")."""
    if not quickshell_patched(local):
        return f"Quickshell {quickshell_version(local) or '?'} is not the patched build"
    installed = quickshell_install_time(local)
    started = process_start_time(agent)
    # /proc/stat's btime is truncated to whole seconds (and moves if the clock is stepped): allow 2 s.
    # The safe direction does not depend on it: a replaced binary reads "(deleted)" below.
    if installed is None or started is None or started + START_TOLERANCE < installed:
        return "the running Quickshell started before the patched build was installed: restart the shell"
    try:
        exe = str((Path(procs.PROC) / str(agent) / "exe").readlink())
    except OSError:
        return "cannot read the running Quickshell's binary"
    if exe.endswith(" (deleted)"):
        return "the running Quickshell's binary was replaced: restart the shell"
    return ""


def quickshell_agents() -> list[int]:
    """This user's running Quickshell processes (the polkit agent is one of them)."""
    me = os.getuid()
    return sorted(p.pid for p in procs.scan().procs.values()
                  if p.comm == "quickshell" and p.state != "Z" and procs.uid(p.pid) == me and busy.counts(p.pid))


SANDBOX_WANTED: dict[str, frozenset[str]] = {
    "ProtectHome": frozenset({"read-only", "no"}),       # /run/user readable (pam-u2f's drop-in)
    "ProtectControlGroups": frozenset({"yes", "no"}),    # no cgroup namespace: the unit name shows
    "ProtectProc": frozenset({"default"}),               # every /proc/<pid> visible to root
}


def helper_sandbox_problems() -> list[str]:
    """What in the polkit helper unit's effective sandbox would blind the root waiter (it then falls
    back on every request: safe, but the queue silently stops working)."""
    tool = settings.tool("systemctl")
    if tool is None:
        return ["cannot read the polkit helper unit (no systemctl)"]
    try:
        done = subprocess.run([tool, "show", "polkit-agent-helper@0-0-0-0.service",
                               *(f"-p{k}" for k in SANDBOX_WANTED)],
                              capture_output=True, text=True, timeout=10, check=False, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return ["cannot read the polkit helper unit"]
    values: dict[str, str] = {}
    for line in done.stdout.splitlines():
        key, _, value = line.partition("=")
        values[key] = value
    return [f"polkit helper unit: {k}={values.get(k, '?')} (needs {' or '.join(sorted(v))}; "
            "pam-u2f's drop-in polkit-agent-helper@.service.d/pam-u2f.conf sets ProtectHome=read-only)"
            for k, v in SANDBOX_WANTED.items() if values.get(k) not in v]


def pam_text() -> str:
    try:
        return settings.file("pam-polkit").read_text(errors="replace")
    except OSError:
        return ""


def helper_setuid() -> bool | None:
    """The polkit helper binary has the setuid bit (a polkit without socket activation)."""
    try:
        mode = settings.file("polkit-helper").stat().st_mode
    except OSError:
        return None
    return bool(mode & stat_mod.S_ISUID)


def helper_socket_active() -> bool:
    tool = settings.tool("systemctl")
    if tool is None:
        return False
    try:
        done = subprocess.run([tool, "is-active", "polkit-agent-helper.socket"], capture_output=True,
                              text=True, timeout=10, check=False, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return done.stdout.strip() == "active"


def may_hide(text: str | None = None, local: Path | None = None, agent: int | None = None) -> tuple[bool, str]:
    """Whether a polkit card may stay hidden while its request waits: the waiter is installed
    right above pam_u2f, pam_u2f has `cue` (PAM speaks before the key blinks, and the card shows),
    no module that talks to the user runs first, Quickshell is the patched build and the running
    agent is that build, and the helper's sandbox lets the waiter see the turn list. The reason
    when not. (The companion also needs its helper claimed and its waiter running.)"""
    state = pam_edit.analyse(pam_text() if text is None else text)
    if not state.adjacent:
        return False, "the PAM waiter is not installed"
    if not state.cue:
        return False, "pam_u2f has no cue"
    if state.talker_first:
        return False, "a module that talks to the user (pam_fprintd) runs before the key"
    problem = agent_problem(agent, local) if agent is not None else (
        "" if quickshell_patched(local) else f"Quickshell {quickshell_version(local) or '?'} is not the patched build")
    if problem:
        return False, problem
    sandbox = helper_sandbox_problems()
    if sandbox:
        return False, sandbox[0]
    return True, ""
```

- [ ] **Step 4: Run the tests and the gate**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_pam_edit.py
make gate
make test
```

Expected: `make gate` clean; `make test`: `414 passed`, `153 model tests pass`, `77 askpass model tests pass`, `all passed`.

- [ ] **Step 5: Commit**

```bash
git add lib/pam_edit.py lib/system_checks.py tests/test_pam_edit.py
git commit -q -m "C2 task 8: PAM file preconditions, insert and line-only removal; patched Quickshell and helper checks

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

---

### Task 9: helper claiming by unit instance name, with the high-water mark

A user process cannot see which request a root helper serves: the cookie travels inside the
socket. What it can read is the helper's unit name in `/proc/<pid>/cgroup`:
`polkit-agent-helper@<n>-<socket cookie>-<peer pid>_<pidfd id>-<uid>.service` (systemd 261), with
`<n>` the socket's connection counter and the peer our Quickshell. A request's companion claims the
helpers of its own agent and uid under `turns/.lock` (controller ruling 5; reviews F9, F-2, m7):

- never one another entry lists, never one at or below the high-water mark (`turns/.helpers`),
  never one at or below any helper a tombstone of the same agent lists (v3, re-review N4: the
  floor is the tombstones' own helpers, not their end time, so the next request's own helper —
  which starts before the previous companion writes its tombstone — is still claimed, while a
  lingering older helper is not);
- the first claim takes only the newest candidate; later claims (a wrong password restarts PAM on
  the same request) only helpers newer than the request's current one;
- "newest" is `(start ticks, counter)` everywhere — the waiter's `current_key` — so a helper-socket
  restart (counter back to 0) changes nothing;
- a tombstone never claims, and `state` can be set in the same write, so a waiter never sees its
  helper listed under a stale state. (Task 10 adds: no claiming after a cancel or the end, and in
  the turn only right after a PAM restart.)

`keyuse.helper_procs` also says whether the helper's root waiter (`auth-turn-pam`, a child of the
helper; a root process's `stat` is world-readable) runs right now: a card hides only then.

**Files:**
- Modify: `lib/keyuse.py`
- Modify: `lib/turns.py`
- Test (modify): `tests/test_keyuse.py`
- Test (modify): `tests/test_turns_v2.py`

**Interfaces:**
- Consumes: `turns` (Task 4), `keyuse` (Task 6), `pam_waiter.HelperUnit/parse_helper_unit`, `busy.polkit_helpers`.
- Produces: `TurnList.claim_helpers(seq: int, candidates: Sequence[tuple[int, int, int]], *, state: PolkitState | None = None) -> PolkitEntry | None` (candidates are `(pid, start, counter)`); `keyuse.HelperProc(pid, start, unit: HelperUnit, waiter: bool = False)`; `keyuse.helper_procs(table, uid) -> list[HelperProc]`.

- [ ] **Step 1: Write the failing tests**

Modify `tests/test_keyuse.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/tests/test_keyuse.py b/tests/test_keyuse.py
index c142176..6b0b1e1 100644
--- a/tests/test_keyuse.py
+++ b/tests/test_keyuse.py
@@ -177,6 +177,17 @@ def test_no_fido_node_no_scan(fake: FakeSystem, tmp_path: Path) -> None:
     assert keyuse.look([], UID).users == ()
 
 
+def test_helper_procs_carry_their_agent(world: World) -> None:
+    world.proc(70, "polkit-agent-helper-1", uid=0, start=60, cgroup=UNIT.format(nr=41, uid=UID))
+    world.proc(71, "polkit-agent-helper-1", uid=0, start=61, cgroup=UNIT.format(nr=42, uid=1001))
+    world.proc(72, "polkit-agent-helper-1", uid=0, start=62, cgroup="0::/odd")   # counted busy, not claimable
+    [h] = keyuse.helper_procs(procs.scan(), UID)
+    assert (h.pid, h.start, h.unit.nr, h.unit.peer, h.waiter) == (70, 60, 41, 1139633, False)
+    world.proc(75, "auth-turn-pam", ppid=70, uid=0)                       # its root waiter runs
+    [h] = keyuse.helper_procs(procs.scan(), UID)
+    assert h.waiter
+
+
 def test_every_fido_node_counts_and_a_keyboard_never_does(world: World, fake: FakeSystem) -> None:
     second = fake.hidraw("hidraw5", FIDO)                      # a second key plugged in while waiting
     keyboard = fake.hidraw("hidraw0", bytes([0x05, 0x01, 0x09, 0x06]))
```

Modify `tests/test_turns_v2.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/tests/test_turns_v2.py b/tests/test_turns_v2.py
index 4cde090..53332f7 100644
--- a/tests/test_turns_v2.py
+++ b/tests/test_turns_v2.py
@@ -387,6 +387,84 @@ def test_many_concurrent_registrations_with_polkit(tmp_path: Path) -> None:
     assert seqs == list(range(seqs[0], seqs[0] + 5))
 
 
+# ---- helper claiming ------------------------------------------------------------------------
+
+def test_claim_helpers_by_counter_and_high_water_mark(tmp_path: Path) -> None:
+    tl = turns.TurnList(tmp_path / "q")
+    a = polkit(tl)
+    claimed = tl.claim_helpers(a["seq"], [(69, 400, 40), (70, 500, 41)])
+    assert claimed is not None
+    assert claimed["helpers"] == [[70, 500, 41]]                  # the first claim: the newest only
+    assert (tl.dir / ".helpers").read_text() == "500 41"
+    again = tl.claim_helpers(a["seq"], [(70, 500, 41), (71, 600, 42)])   # a wrong-password restart
+    assert again is not None
+    assert again["helpers"] == [[70, 500, 41], [71, 600, 42]]
+    b = polkit(tl)
+    late = tl.claim_helpers(b["seq"], [(70, 500, 41), (71, 600, 42), (69, 400, 40)])
+    assert late is not None
+    assert late["helpers"] == []                  # listed elsewhere, or older than the mark: an orphan
+    reset = tl.claim_helpers(b["seq"], [(80, 900, 0)])   # the helper socket restarted: counter at 0
+    assert reset is not None
+    assert reset["helpers"] == [[80, 900, 0]]
+
+
+def test_claim_sets_the_state_in_the_same_write(tmp_path: Path) -> None:
+    tl = turns.TurnList(tmp_path / "q")
+    a = polkit(tl)
+    claimed = tl.claim_helpers(a["seq"], [(70, 500, 41)], state="turn")
+    assert claimed is not None
+    assert (claimed["state"], claimed["helpers"]) == ("turn", [[70, 500, 41]])
+
+
+def test_a_helper_older_than_the_last_tombstones_helpers_is_not_adopted(tmp_path: Path) -> None:
+    """System review m7: request A (cancelled while pam_u2f ran) leaves its helper alive; request
+    B's companion must not claim an even older lingering helper as its own."""
+    tl = turns.TurnList(tmp_path / "q")
+    a = polkit(tl)
+    tl.claim_helpers(a["seq"], [(70, 500, 41)])
+    tl.update_polkit(a["seq"], cancelled=True, ended=time.time())
+    (tl.dir / ".helpers").write_text("0 0")                       # whatever the mark says
+    b = polkit(tl)
+    claimed = tl.claim_helpers(b["seq"], [(69, 450, 40)])
+    assert claimed is not None
+    assert claimed["helpers"] == []
+
+
+def test_the_next_requests_helper_is_claimed_though_it_started_before_the_tombstone(tmp_path: Path) -> None:
+    """Rereview N4: Quickshell starts B's helper as A's flow completes, before A's companion reads
+    its EOF and writes the tombstone; B must still claim it."""
+    tl = turns.TurnList(tmp_path / "q")
+    a = polkit(tl)
+    tl.claim_helpers(a["seq"], [(70, 500, 41)])
+    b_helper = (71, 520, 42)                                      # started 200 ms before A's end
+    tl.update_polkit(a["seq"], cancelled=True, ended=time.time())
+    b = polkit(tl)
+    claimed = tl.claim_helpers(b["seq"], [b_helper])
+    assert claimed is not None
+    assert claimed["helpers"] == [[71, 520, 42]]
+
+
+def test_claim_in_connection_order_and_not_for_tombstones(tmp_path: Path) -> None:
+    tl = turns.TurnList(tmp_path / "q")
+    a = polkit(tl)
+    claimed = tl.claim_helpers(a["seq"], [(71, 600, 42)])
+    assert claimed is not None
+    claimed = tl.claim_helpers(a["seq"], [(72, 600, 43), (73, 600, 44)])   # same tick: counter decides
+    assert claimed is not None
+    assert claimed["helpers"] == [[71, 600, 42], [72, 600, 43], [73, 600, 44]]
+    tl.update_polkit(a["seq"], cancelled=True)
+    assert tl.claim_helpers(a["seq"], [(74, 700, 45)]) is None
+    assert tl.claim_helpers(999, [(74, 700, 45)]) is None
+
+
+def test_corrupt_mark_reads_as_zero(tmp_path: Path) -> None:
+    tl = turns.TurnList(tmp_path / "q")
+    a = polkit(tl)
+    (tl.dir / ".helpers").write_text("garbage")
+    claimed = tl.claim_helpers(a["seq"], [(70, 5, 1)])
+    assert claimed is not None
+    assert claimed["helpers"] == [[70, 5, 1]]
+
 
 def test_hostile_polkit_text_is_cleaned(tmp_path: Path) -> None:
     tl = turns.TurnList(tmp_path / "q")
```

- [ ] **Step 2: Run them to see them fail**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_turns_v2.py tests/test_keyuse.py
```

Expected: FAIL — 7 failed: the claim tests (`AttributeError: 'TurnList' object has no attribute 'claim_helpers'`) and `test_helper_procs_carry_their_agent` (`AttributeError: module 'keyuse' has no attribute 'helper_procs'`).

- [ ] **Step 3: Implement**

Modify `lib/keyuse.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/lib/keyuse.py b/lib/keyuse.py
index 1a31d79..86b8a09 100644
--- a/lib/keyuse.py
+++ b/lib/keyuse.py
@@ -183,6 +183,27 @@ def unlisted_helpers(table: procs.Table, entries: Sequence[AnyEntry], uid: int)
             for p in busy.polkit_helpers(table, uid) if (p.pid, p.start) not in listed]
 
 
+@dataclass(frozen=True)
+class HelperProc:
+    pid: int
+    start: int
+    unit: HelperUnit
+    waiter: bool = False     # its root PAM waiter (auth-turn-pam) runs under it right now
+
+
+def helper_procs(table: procs.Table, uid: int) -> list[HelperProc]:
+    """This user's live polkit helpers with a readable unit name (the agent pid is in it), and
+    whether the root waiter runs under each (a root process's stat and comm are world-readable)."""
+    found: list[HelperProc] = []
+    for p in busy.polkit_helpers(table, uid):
+        unit = parse_helper_unit(procs.cgroup(p.pid))
+        if unit is not None and unit.uid == uid:
+            waiter = any((c := table.live(child)) is not None and c.comm == WAITER_COMM
+                         for child in table.children.get(p.pid, []))
+            found.append(HelperProc(pid=p.pid, start=p.start, unit=unit, waiter=waiter))
+    return found
+
+
 @dataclass
 class Debounce:
     """For cancelling only: an open shorter than one scan is ignored unless it is still there at
```

Modify `lib/turns.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/lib/turns.py b/lib/turns.py
index efba70a..adb330b 100644
--- a/lib/turns.py
+++ b/lib/turns.py
@@ -479,6 +479,54 @@ class TurnList:
             self._write(self._path(seq), json.dumps(entry))
             return True
 
+    def _mark(self) -> tuple[int, int]:
+        """The helper high-water mark: (start ticks, connection counter) of the newest helper any
+        request has claimed."""
+        data = _read_small(self.dir / ".helpers", 64)
+        try:
+            start, nr = (int(x) for x in (data or b"").decode().split())
+        except ValueError:
+            return 0, 0
+        return start, nr
+
+    def claim_helpers(self, seq: int, candidates: Sequence[tuple[int, int, int]], *,
+                      state: PolkitState | None = None) -> PolkitEntry | None:
+        """Add to request `seq` the candidate helpers (pid, start, counter) that are its own; set
+        `state` in the same write (so its waiter never sees the helper listed with a stale state).
+
+        The caller passes only helpers of its own agent and uid. A candidate is taken when no entry
+        lists it, it is newer than the high-water mark, and newer than every helper a tombstone of
+        the same agent lists (a lingering helper of an earlier request is never adopted, and the
+        next request's own helper, which starts before that tombstone is written, still is). The
+        first claim takes only the newest candidate; later ones (a wrong password restarts the PAM
+        session on the same request) only candidates newer than the request's current helper.
+        Order and "newest" are by (start ticks, counter), the waiter's `current_key`. The mark
+        advances. None if `seq` is gone or a tombstone (a tombstone never claims)."""
+        with self.locked():
+            entry = read_entry(self._path(seq))
+            if entry is None or entry["kind"] != "polkit" or is_tombstone(entry):
+                return None
+            everything = self._all()
+            listed = {(h[0], h[1]) for e in everything if e["kind"] == "polkit" for h in e["helpers"]}
+            floor = max(((h[1], h[2]) for e in everything if e["kind"] == "polkit" and is_tombstone(e)
+                         and e["agent"][0] == entry["agent"][0] for h in e["helpers"]), default=(0, 0))
+            mark = max(self._mark(), floor)
+            new = sorted((c for c in candidates if (c[0], c[1]) not in listed and (c[1], c[2]) > mark),
+                         key=lambda c: (c[1], c[2]))
+            if entry["helpers"]:
+                newest = max((h[1], h[2]) for h in entry["helpers"])
+                new = [c for c in new if (c[1], c[2]) > newest]
+            else:
+                new = new[-1:]
+            if new:
+                entry["helpers"] = [*entry["helpers"], *([pid, start, nr] for pid, start, nr in new)]
+                self._write(self.dir / ".helpers", f"{new[-1][1]} {new[-1][2]}")
+            if new or state is not None:
+                if state is not None:
+                    entry["state"] = state
+                self._write(self._path(seq), json.dumps(entry))
+            return entry
+
     def get(self, seq: int) -> AnyEntry | None:
         return read_entry(self._path(seq))
 
```

- [ ] **Step 4: Run the tests and the gate**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_keyuse.py tests/test_turns_v2.py
make gate
make test
```

Expected: `make gate` clean; `make test`: `421 passed`, `153 model tests pass`, `77 askpass model tests pass`, `all passed`.

- [ ] **Step 5: Commit**

```bash
git add lib/keyuse.py lib/turns.py tests/test_keyuse.py tests/test_turns_v2.py
git commit -q -m "C2 task 9: claim polkit helpers by unit name, agent and counter above a high-water mark

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

---

### Task 10: the companion (`auth-turn polkit-session`)

One per polkit request, started by the card with the cookie and label on its first stdin line
(never argv: every user can read `/proc/<pid>/cmdline`). It registers the request, claims its
helpers, decides with `ready()`, prints one JSON line per change, posts the waiting notification,
cancels at the deadline, applies the narrowed mid-request rule, and ends on stdin EOF by leaving a
tombstone. The `Session` class holds every decision and is tested in-process against a fake world;
`run()` is the stdin/stdout loop (tested as a program).

v2 (controller rulings 2, 4, 5; reviews F3/F-3, F4, F5, F9/F-2, m1):

- **Hiding follows the spec.** The card is shown (`turn`) until this request's current helper is
  claimed **and** its root waiter is seen running under it, and only then, if `may_hide`, does it
  say `waiting` (hide). No hidden period before the claim. So a card can show for a moment and then
  hide (the claim arrives after the first show; Task 3 estimates and Task 18 records how long).
  With nothing claimed after `claim_wait`, or a waiter that stops running while hidden, the turn is
  for good.
- **stdin is buffered properly:** words written right after the start line in the same read (a
  `pam`, a `cancel`) are kept; stdin is read before every tick, so an EOF is seen before any helper
  is looked at.
- **Only EOF ends the flow.** An internal error shows the card (`turn`, reason `error: …`) and exits
  leaving the entry as it is (not a tombstone); SIGTERM exits the same way, silently. The waiter
  then sees a dead companion and runs `pam_u2f` (exit 1).
- **Claiming:** only before the turn, or in it for `claim_wait` after a `restart` line (the card
  sends it on `authenticationFailed`); never after a cancel. A finishing companion therefore never
  takes the next request's helper.

v3 (re-review R2, ruling 3): a claim happens only if stdin has nothing unread, checked after the
scan: Quickshell ends a flow (our EOF) before it starts the next, so a helper seen while stdin was
still quiet cannot be the next request's. Notification dismisses run in the background. And
`tools/key_survey.py --companion` times this tree's companion from start to first line (test mode,
a temporary runtime), for Task 3's estimate of the brief show.

**Files:**
- Modify: `lib/auth_turn_cli.py`
- Create: `lib/polkit_session.py`
- Modify: `tools/key_survey.py`
- Test (modify): `tests/test_key_survey.py`
- Test (create): `tests/test_polkit_session.py`

**Interfaces:**
- Consumes: `turns` (`register_polkit`, `claim_helpers(state=)`, `update_polkit`, `get`, `live`, `ready`, `is_tombstone`), `pam_waiter.current_key`, `keyuse` (`look`, `helper_procs` with `.waiter`, `Debounce`, `Look.busy/taken`, `KeyUser`), `notices` (`WaitingNotice`, `sweep`, wording, `new_token`), `events.event/dismiss`, `system_checks.may_hide(agent=)`, `keywatch.KeyWatch`, `keys.watch_paths`, `settings.seconds("claim_wait"|"cancel_ack"|"polkit_limit"|"key_scan")`.
- Produces (`polkit_session`): `ENTRY`; `World(helpers: tuple[HelperProc, ...], look: Look)`; `read_world(tl, uid, debounce) -> World`; `Session(tl, entry, *, may_hide: tuple[bool, str], notice, emit: Callable[[dict[str, object]], None], now=time.time, claim_wait=None, cancel_ack=None, quiet=None)` (`quiet() -> bool`: stdin has nothing unread) with `.tick(world)`, `.line(text)`, `.end()` (EOF only), `.fail(reason)` (error/SIGTERM: no tombstone), `.go(reason)`, `.show(reason)`, `.cancel(reason, v=None, taker="")`, `.state` (`starting`/`waiting`/`turn`/`cancelled`), `.finished`, `.seq`; `prune_stale(tl)`; `read_first_line(fd, timeout) -> tuple[dict[str, str] | None, bytes]`; `split_lines(data: bytes) -> tuple[list[str], bytes]`; `Terminated`; `run(stdin=0, stdout=1) -> int`. CLI `auth-turn polkit-session`.
- Protocol: stdin `{"cookie", "label", "actionId"}` then `pam` / `restart` / `cancel` / EOF; stdout `{"state": "waiting"|"turn"|"cancelled"|"done", "place", "blockedBy", "waitedMs", "reason"}` (reasons include `no helper with a running waiter claimed yet` for the provisional show, `ready`, `pam`, `no helper claimed`, `the PAM waiter is not running`, `the key is in use by this request`, a `may_hide` reason, `entry gone`, `limit`, `taken`, `user`, `error: …`, `no start line`, `no entry: …`).
- Also: `tools/key_survey.py` `probe_companion(runs) -> int`, CLI `--companion [--runs N]`.

- [ ] **Step 1: Write the failing tests**

Modify `tests/test_key_survey.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/tests/test_key_survey.py b/tests/test_key_survey.py
index 2b35490..f8da520 100644
--- a/tests/test_key_survey.py
+++ b/tests/test_key_survey.py
@@ -2,11 +2,13 @@
 
 from __future__ import annotations
 
+import json
 from typing import TYPE_CHECKING
 
 import key_survey as ks
 
 if TYPE_CHECKING:
+    import pytest
     from conftest import FakeSystem
 
 FIDO = bytes([0x06, 0xD0, 0xF1, 0x09, 0x01])
@@ -36,3 +38,10 @@ def test_tally_counts_sightings_and_the_longest_stretch(fake: FakeSystem) -> Non
     (fake.proc / "71" / "fd" / "40").unlink()
     tally.update(ks.look(), 5.0)
     assert tally.summary(6.0) == {"brave": {"seen": 1.0, "longest_s": 5.0}}
+
+
+def test_the_companion_probe_times_a_test_mode_start(capsys: pytest.CaptureFixture[str]) -> None:
+    assert ks.probe_companion(1) == 0
+    out = json.loads(capsys.readouterr().out)
+    assert out["companion_runs"] == 1
+    assert 0 < out["min_ms"] < 30_000
```

Create `tests/test_polkit_session.py`:

```python
"""The polkit companion: claiming, the waiting/turn decision, notifications, limits, cancels, the
mid-request rule, tombstones (in-process with a fake world), and the stdin/stdout protocol (as a
program)."""

from __future__ import annotations

import json
import os
import select
import signal
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

import keyuse
import notices
import pam_waiter
import polkit_session as ps
import procs
import turns

if TYPE_CHECKING:
    from collections.abc import Sequence

    import pytest

BIN = Path(__file__).resolve().parent.parent / "bin" / "auth-turn"
AGENT = 1139633
BRAVE = keyuse.External(pid=4120, start=1, comm="brave", use="open", name="Brave",
                        long_name="Brave (brave, pid 4120)", browser=True)
LABEL = "Authorize running '/usr/bin/true'"


class Clock:
    def __init__(self) -> None:
        self.t: float = 1_000_000.0

    def __call__(self) -> float:
        return self.t


class Toasts:
    def __init__(self) -> None:
        self.sent: list[tuple[str, str, list[str]]] = []
        self.dismissed: list[str] = []

    def send(self, summary: str, body: str, *, urgency: str = "normal", click: Sequence[str] = ()) -> int | None:
        assert urgency == "critical"
        self.sent.append((summary, body, list(click)))
        return 5

    def dismiss(self, token: str) -> bool:
        self.dismissed.append(token)
        return True


class Harness:
    def __init__(self, tmp_path: Path, *, may_hide: tuple[bool, str] = (True, "")) -> None:
        self.clock: Clock = Clock()
        self.tl: turns.TurnList = turns.TurnList()
        self.toasts: Toasts = Toasts()
        self.out: list[dict[str, object]] = []
        entry = self.tl.register_polkit(os.getpid(), LABEL, "", agent=(AGENT, 1), token="auth-0b1c",
                                        limit=60.0, now=self.clock())
        notice = notices.WaitingNotice("auth-0b1c", ["auth-turn", "cancel"], grace=1.5,
                                       send=self.toasts.send, dismiss=self.toasts.dismiss)
        self.session: ps.Session = ps.Session(self.tl, entry, may_hide=may_hide, notice=notice,
                                              emit=self.out.append, now=self.clock, claim_wait=2.0,
                                              cancel_ack=1.0)

    def world(self, *, helpers: Sequence[tuple[int, int, int, int]] = (), busy: Sequence[keyuse.External] = (),
              locked: Sequence[tuple[int, int]] = (), no_waiter: Sequence[int] = ()) -> ps.World:
        procs_ = tuple(keyuse.HelperProc(pid=p, start=s, unit=pam_waiter.HelperUnit(nr=n, peer=peer, uid=1000),
                                         waiter=p not in no_waiter)
                       for p, s, n, peer in helpers)
        users = tuple(keyuse.KeyUser(pid=p, start=s, comm="polkit-agent-he", use="lock") for p, s in locked)
        return ps.World(helpers=procs_, look=keyuse.Look(table=procs.Table(), users=users,
                                                         externals=tuple(busy), steady=tuple(busy), unlisted=()))

    def tick(self, after: float = 0.0, *, helpers: Sequence[tuple[int, int, int, int]] = (),
             busy: Sequence[keyuse.External] = (), locked: Sequence[tuple[int, int]] = (),
             no_waiter: Sequence[int] = ()) -> None:
        self.clock.t += after
        self.session.tick(self.world(helpers=helpers, busy=busy, locked=locked, no_waiter=no_waiter))

    def states(self) -> list[tuple[object, object]]:
        return [(m["state"], m["reason"]) for m in self.out]

    def entry(self) -> turns.PolkitEntry:
        e = self.tl.get(self.session.seq)
        assert e is not None
        assert e["kind"] == "polkit"
        return e


MINE = (7000, 5000, 41, AGENT)          # pid, start, counter, agent pid


def test_ready_at_once_is_the_turn(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE])
    assert h.states() == [("turn", "ready")]
    assert h.entry()["state"] == "turn"
    assert h.entry()["helpers"] == [[7000, 5000, 41]]
    assert h.toasts.sent == []


def test_helpers_of_another_agent_are_not_claimed(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[(7001, 5001, 42, 999)], busy=[BRAVE])
    assert h.entry()["helpers"] == []
    assert h.states() == [("turn", SHOWN)]                    # shown until its own helper is claimed


SHOWN = "no helper with a running waiter claimed yet"


def test_shown_until_claimed_then_the_turn_for_good_after_the_claim_wait(tmp_path: Path) -> None:
    """Controller ruling 2: no hidden period before the claim; the card is shown (turn)."""
    h = Harness(tmp_path)
    h.tick(busy=[BRAVE])
    h.tick(1.0, busy=[BRAVE])
    assert h.states() == [("turn", SHOWN)]
    h.tick(1.1, busy=[BRAVE])
    assert h.states() == [("turn", SHOWN), ("turn", "no helper claimed")]
    h.tick(0.5, helpers=[MINE], busy=[BRAVE])                 # a claim now never hides it again
    assert h.states()[-1] == ("turn", "no helper claimed")


def test_shown_then_hidden_once_the_helper_and_its_waiter_are_seen(tmp_path: Path) -> None:
    """The brief show-then-hide: the card shows at once, the claim (and the waiter) arrive later."""
    h = Harness(tmp_path)
    h.tick(busy=[BRAVE])
    h.tick(0.1, helpers=[MINE], busy=[BRAVE], no_waiter=[7000])   # claimed; pam_exec not started yet
    assert h.states() == [("turn", SHOWN)]
    assert h.entry()["helpers"] == [[7000, 5000, 41]]
    h.tick(0.1, helpers=[MINE], busy=[BRAVE])
    assert [m["state"] for m in h.out] == ["turn", "waiting"]


def test_a_waiter_that_stops_running_shows_the_card_for_good(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    assert h.states() == [("waiting", "")]
    h.tick(2.5, helpers=[MINE], busy=[BRAVE], no_waiter=[7000])   # it crashed, or its alarm fired
    assert h.states()[-1] == ("turn", "the PAM waiter is not running")


def test_no_claim_in_the_turn_without_a_restart(tmp_path: Path) -> None:
    """Plan review F9/F-2: a finishing companion must not take the next request's helper."""
    h = Harness(tmp_path)
    h.tick(helpers=[MINE])
    assert h.states() == [("turn", "ready")]
    nxt = (7100, 6000, 42, AGENT)                             # the next request's helper, EOF not read yet
    h.tick(0.2, helpers=[MINE, nxt])
    assert h.entry()["helpers"] == [[7000, 5000, 41]]


def test_a_restart_lets_the_turn_claim_its_new_helper(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE])
    h.session.line("restart")                                 # a wrong password: PAM starts over
    again = (7100, 6000, 42, AGENT)
    h.tick(0.2, helpers=[MINE, again])
    assert h.entry()["helpers"] == [[7000, 5000, 41], [7100, 6000, 42]]
    h.tick(3.0, helpers=[MINE, again, (7200, 7000, 43, AGENT)])   # long after: not any more
    assert len(h.entry()["helpers"]) == 2


def test_a_failure_shows_the_card_and_leaves_the_entry_for_the_fallback(tmp_path: Path) -> None:
    """Controller ruling 4: an internal error or SIGTERM is not the end of the flow."""
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    h.session.fail("error: LockTimeout")
    assert h.states()[-1] == ("turn", "error: LockTimeout")
    e = h.entry()
    assert not turns.is_tombstone(e)
    assert e["state"] == "waiting"                             # the waiter falls back once we are gone


def test_never_hides_without_the_waiter(tmp_path: Path) -> None:
    h = Harness(tmp_path, may_hide=(False, "the PAM waiter is not installed"))
    h.tick(helpers=[MINE], busy=[BRAVE])
    assert h.states() == [("turn", "the PAM waiter is not installed")]


def test_waiting_then_notification_then_turn(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    assert h.out == [{"state": "waiting", "place": 1, "blockedBy": "Brave (brave, pid 4120)", "waitedMs": 0,
                      "reason": ""}]
    h.tick(1.0, helpers=[MINE], busy=[BRAVE])
    assert h.toasts.sent == []                                # within the 1.5 s grace
    assert len(h.out) == 1                                    # nothing changed: nothing said
    h.tick(0.6, helpers=[MINE], busy=[BRAVE])
    [(summary, body, click)] = h.toasts.sent
    assert summary == "Authorization waiting · next in line · auth-0b1c"
    assert body.startswith(f"{LABEL} — your security key is in use by Brave.")
    assert click == ["auth-turn", "cancel"]
    h.tick(1.0, helpers=[MINE])                               # Brave closed its window
    assert h.states()[-1] == ("turn", "ready")
    h.session.notice.join()                                   # the dismiss runs in the background
    assert h.toasts.dismissed == ["auth-0b1c"]


def test_a_pam_message_while_waiting_is_the_turn(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    h.session.line("pam\n")
    assert h.states() == [("waiting", ""), ("turn", "pam")]
    assert h.entry()["state"] == "turn"


def test_our_helper_holding_the_lock_while_waiting_is_the_turn(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    h.tick(0.2, helpers=[MINE], busy=[BRAVE], locked=[(7000, 5000)])
    assert h.states()[-1] == ("turn", "the key is in use by this request")


def test_the_limit_cancels_the_card_first_then_marks_the_entry(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    h.tick(2.0, helpers=[MINE], busy=[BRAVE])
    assert len(h.toasts.sent) == 1
    h.tick(58.0, helpers=[MINE], busy=[BRAVE])
    assert h.states()[-1] == ("cancelled", "limit")
    assert h.entry()["cancelled"] is False                    # the card cancels the flow first
    log = [json.loads(x) for x in (tmp_path / "state/events.log").read_text().splitlines()]
    assert (log[-1]["kind"], log[-1]["action"]) == ("polkit-limit", LABEL)
    h.session.notice.join()                                   # the dismiss runs in the background
    assert h.toasts.dismissed == ["auth-0b1c"]
    h.tick(0.5, helpers=[MINE], busy=[BRAVE])
    assert h.entry()["cancelled"] is False
    h.tick(0.6, helpers=[MINE], busy=[BRAVE])                 # cancel_ack: the card never ended it
    assert h.entry()["cancelled"] is True
    h.session.end()
    assert turns.is_tombstone(h.entry())


def test_the_flow_ending_after_a_cancel_marks_the_tombstone_cancelled(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    h.session.line("cancel")                                  # Escape is impossible while hidden; the lock screen
    assert h.states()[-1] == ("cancelled", "user")
    h.session.end()                                           # stdin EOF
    e = h.entry()
    assert (e["cancelled"], e["state"]) == (True, "waiting")
    assert "ended" in e


def test_a_notification_click_cancels(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    assert h.tl.request_cancel(h.session.seq, h.entry()["pid_start"])
    h.tick(0.1, helpers=[MINE], busy=[BRAVE])
    assert h.states()[-1] == ("cancelled", "user")
    assert not (tmp_path / "state/events.log").exists()       # the user's own cancel is not logged


def test_mid_request_only_while_our_helper_holds_the_key(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE])
    h.tick(0.3, helpers=[MINE], busy=[BRAVE])                 # pam_u2f not on the key (password prompt)
    assert h.states() == [("turn", "ready")]
    h.tick(0.3, helpers=[MINE], busy=[BRAVE], locked=[(7000, 5000)])
    assert h.states()[-1] == ("cancelled", "taken")
    assert h.out[-1]["blockedBy"] == "Brave"
    log = json.loads((tmp_path / "state/events.log").read_text().splitlines()[-1])
    assert log["kind"] == "polkit-taken"


def test_end_without_a_cancel_is_a_done_tombstone(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE])
    h.session.end()
    h.session.end()
    e = h.entry()
    assert (e["state"], e["cancelled"]) == ("done", False)
    assert h.tl.live() == []


def test_a_client_giving_up_while_waiting_ends_silently(tmp_path: Path) -> None:
    """systemctl's D-Bus call times out after 25 s: polkit cancels the request, the card's flow
    ends, stdin closes. An end, not a limit: the toast goes, nothing is logged or notified."""
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    h.tick(25.0, helpers=[MINE], busy=[BRAVE])
    assert len(h.toasts.sent) == 1
    h.session.end()
    h.session.notice.join()                                   # the dismiss runs in the background
    assert h.toasts.dismissed == ["auth-0b1c"]
    assert (h.entry()["state"], h.entry()["cancelled"]) == ("done", False)
    assert not (tmp_path / "state/events.log").exists()
    assert [m["state"] for m in h.out] == ["waiting"]


def test_a_clock_jump_never_breaks_the_wait(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(helpers=[MINE], busy=[BRAVE])
    h.tick(-3600.0, helpers=[MINE], busy=[BRAVE])             # the wall clock was set back an hour
    assert h.states() == [("waiting", "")]
    assert h.toasts.sent == []
    h.tick(3600.0 + 61.0, helpers=[MINE], busy=[BRAVE])       # and forward again, past the deadline
    assert h.states()[-1] == ("cancelled", "limit")


def test_waits_behind_an_earlier_ssh_and_says_so(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    tl = h.tl
    s = tl.register("ssh", os.getpid(), "root@old-tower", "claude (pid 1)")
    tl.update(s["seq"], state="active")
    h.tick(helpers=[MINE])
    assert h.out[-1]["state"] == "waiting"
    assert h.out[-1]["blockedBy"] == "SSH login to root@old-tower (claude (pid 1))"


# ---- the program --------------------------------------------------------------------------

def start() -> subprocess.Popen[bytes]:
    return subprocess.Popen([str(BIN), "polkit-session"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)


def read_line(child: subprocess.Popen[bytes], timeout: float = 10) -> dict[str, object]:
    assert child.stdout is not None
    ready_fds, _, _ = select.select([child.stdout], [], [], timeout)
    assert ready_fds, "no output"
    data: dict[str, object] = json.loads(child.stdout.readline())
    return data


def test_program_says_turn_and_tombstones_at_eof(tmp_path: Path) -> None:
    child = start()
    assert child.stdin is not None
    child.stdin.write(json.dumps({"cookie": "c1", "label": LABEL, "actionId": "org.x"}).encode() + b"\n")
    child.stdin.flush()
    assert read_line(child)["state"] == "turn"                # the key is free
    [entry] = turns.TurnList().entries()
    assert entry["kind"] == "polkit"
    assert entry["label"] == LABEL
    child.stdin.close()
    assert child.wait(timeout=10) == 0
    assert turns.TurnList().live() == []


def test_program_sigterm_leaves_the_entry_for_the_waiters_fallback(tmp_path: Path) -> None:
    child = start()
    assert child.stdin is not None
    child.stdin.write(json.dumps({"cookie": "c1", "label": LABEL}).encode() + b"\n")
    child.stdin.flush()
    read_line(child)
    seq = turns.TurnList().entries()[0]["seq"]
    child.send_signal(signal.SIGTERM)
    assert child.wait(timeout=10) == 0
    e = turns.TurnList().get(seq)
    assert e is not None
    assert e["kind"] == "polkit"
    assert not turns.is_tombstone(e)                          # SIGTERM is not the end of the flow
    assert turns.TurnList().live() == []                      # its companion is gone: not live


def test_program_hears_words_sent_with_the_start_line(tmp_path: Path) -> None:
    """Plan review F4/m1: the start line and `cancel` arrive in one read."""
    child = start()
    assert child.stdin is not None
    child.stdin.write(json.dumps({"cookie": "c1", "label": LABEL}).encode() + b"\ncancel\n")
    child.stdin.flush()
    assert read_line(child)["state"] == "cancelled"
    child.stdin.close()
    assert child.wait(timeout=10) == 0


def test_program_bad_first_line_shows_the_card(tmp_path: Path) -> None:
    child = start()
    assert child.stdin is not None
    child.stdin.write(b"not json\n")
    child.stdin.close()
    assert read_line(child)["state"] == "turn"
    assert child.wait(timeout=10) == 2
    assert turns.TurnList().entries() == []


def test_program_dismisses_toasts_of_killed_companions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    shell = tmp_path / "shell"
    log = tmp_path / "shell.log"
    shell.write_text(f'#!/bin/sh\necho "$@" >> {log}\n')
    shell.chmod(0o755)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SHELL", str(shell))
    tl = turns.TurnList()
    dead = subprocess.Popen(["/usr/bin/sleep", "30"])
    stale = tl.register_polkit(dead.pid, "x", "", agent=(1, 1), token="auth-dead", limit=60)
    dead.kill()
    dead.wait()
    child = start()
    assert child.stdin is not None
    child.stdin.write(json.dumps({"cookie": "c2", "label": LABEL}).encode() + b"\n")
    child.stdin.flush()
    read_line(child)
    child.stdin.close()
    child.wait(timeout=10)
    assert "notifications dismiss auth-dead" in log.read_text()
    assert tl.get(stale["seq"]) is None


def test_read_first_line_keeps_what_follows(tmp_path: Path) -> None:
    r, w = os.pipe()
    os.write(w, b'{"cookie": "c", "label": "L"}\npam\ncan')
    first, rest = ps.read_first_line(r, 1.0)
    os.close(r)
    os.close(w)
    assert first == {"cookie": "c", "label": "L"}
    assert ps.split_lines(rest) == (["pam"], b"can")


def test_split_lines() -> None:
    assert ps.split_lines(b"pam\ncan") == (["pam"], b"can")
    assert ps.split_lines(b"") == ([], b"")


def test_a_polite_libfido2_waiter_never_cancels_across_a_close_and_reopen(tmp_path: Path) -> None:
    """System review m8: libfido2 1.17 closes and reopens after winning the lock; a waiter queued
    behind our helper shows as `waiting`, gone for a scan, then `waiting` again: no cancel."""
    polite = keyuse.External(pid=77, start=1, comm="fido2-token", use="waiting", name="fido2-token",
                             long_name="fido2-token (fido2-token, pid 77)")
    h = Harness(tmp_path)
    h.tick(helpers=[MINE])
    for seen in ([polite], [], [polite]):
        h.tick(0.25, helpers=[MINE], busy=seen, locked=[(7000, 5000)])
    assert h.states() == [("turn", "ready")]


def test_no_claim_while_stdin_has_unread_words(tmp_path: Path) -> None:
    """Rereview R2: an EOF (or `end`) may be waiting in the pipe: the next request's helper, seen in
    the same scan, must not be claimed before it is read."""
    h = Harness(tmp_path)
    h.session.quiet = lambda: False
    h.tick(helpers=[MINE], busy=[BRAVE])
    assert h.entry()["helpers"] == []
    h.session.quiet = lambda: True
    h.tick(0.1, helpers=[MINE], busy=[BRAVE])
    assert h.entry()["helpers"] == [[7000, 5000, 41]]
```

- [ ] **Step 2: Run them to see them fail**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_polkit_session.py
```

Expected: FAIL — `ModuleNotFoundError: No module named 'polkit_session'`.

- [ ] **Step 3: Implement**

Modify `lib/auth_turn_cli.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/lib/auth_turn_cli.py b/lib/auth_turn_cli.py
index c62ed10..f910fad 100644
--- a/lib/auth_turn_cli.py
+++ b/lib/auth_turn_cli.py
@@ -6,6 +6,7 @@
   release SEQ
   list [--json]              entries in order (and whether a polkit helper is live)
   cancel --seq N --start S   a waiting notification's click: cancel N if it still waits
+  polkit-session             the polkit card's companion for one request (stdin/stdout protocol)
   ssh-gate LABEL HOST PORT   the Match exec gate (always exits 1)
   watchdog SEQ PID START     started by the gate, detached
   self-test                  exercise the list in a temporary directory (the installer runs it)
@@ -22,6 +23,7 @@ from pathlib import Path
 
 import busy
 import events
+import polkit_session
 import procs
 import settings
 import watchdog
@@ -61,6 +63,7 @@ def _parser() -> argparse.ArgumentParser:
     c = sub.add_parser("cancel")
     c.add_argument("--seq", type=int, required=True)
     c.add_argument("--start", type=int, required=True)
+    sub.add_parser("polkit-session")
     sub.add_parser("self-test")
     return p
 
@@ -121,6 +124,8 @@ def main(argv: list[str]) -> int:
         return ssh_gate(args.label, args.original_host, args.port)
     if cmd == "self-test":
         return self_test()
+    if cmd == "polkit-session":
+        return polkit_session.run()
     tl = TurnList()
     if cmd == "register":
         print(tl.register(args.kind, args.pid, args.label, describe(args.pid))["seq"])
```

Create `lib/polkit_session.py`:

```python
"""auth-turn polkit-session: the companion of one polkit request, started by the polkit card.

The card starts one per request cookie, from beginFlow, and it lives until the request ends. It
registers the request's entry, claims its helpers by unit instance name (agent pid = our
Quickshell, uid ours, newer than the high-water mark and than the agent's last tombstone),
decides `waiting` / `turn` with the one ready rule, and tells the card. The root waiter only
obeys what it writes.

stdin (from the card):  first line  {"cookie": "...", "label": "Authorize running '...'", "actionId": "..."}
                        pam         a PAM conversation event: the card is shown, so this is the turn
                        restart     PAM restarted on this request (a wrong password): a new helper
                        cancel      the card cancelled the flow (Escape, the lock screen)
                        EOF         the flow ended
stdout (to the card), one JSON line per change:
                        {"state": "waiting"|"turn"|"cancelled"|"done", "place": 2,
                         "blockedBy": "Brave (brave, pid 4120)", "waitedMs": 1800, "reason": "..."}

Rules:
- the card is shown (`turn`) until this request's current helper is claimed and its root waiter
  (auth-turn-pam) is seen running under it, and only then may it hide (`waiting`), and only if
  `system_checks.may_hide` holds (the waiter installed right above pam_u2f with `cue`, no talking
  module first, the running Quickshell is the patched build, the helper sandbox lets the waiter
  see the list). So a card can show for a moment and then hide; with nothing claimed after
  `claim_wait`, or a waiter that stops running, the turn is for good;
- while waiting: after `notice_grace` a critical notification, replaced on change, dismissed at
  the turn, the end or a cancel; a click (auth-turn cancel) cancels;
- at the deadline (`polkit_limit` of total waiting): cancel, notify, log;
- in its turn, while one of its helpers holds the key's flock, an outside program taking the key
  (`lock` or `open`, debounced) cancels it; once pam_u2f is over, nothing outside cancels it;
- a cancel is asked of the card first ("cancelled" on stdout); `cancelled: true` is written when
  the flow has ended (stdin EOF), or after `cancel_ack` at the latest;
- only stdin EOF (the flow really ended) leaves a tombstone. An internal error, or SIGTERM, shows
  the card and exits leaving the entry as it is: the waiter sees the companion gone and runs
  pam_u2f. At start, toasts of companions and waiters that were killed are dismissed.
"""

from __future__ import annotations

import contextlib
import json
import os
import select
import signal
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, cast

import events
import keys
import keyuse
import notices
import procs
import settings
import system_checks
from keywatch import KeyWatch
from pam_waiter import current_key
from turns import PolkitEntry, PolkitState, TurnList, Verdict, is_tombstone, ready

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import FrameType

ENTRY = Path(__file__).resolve().parent.parent / "bin/auth-turn"
FIRST_LINE_WAIT = 2.0


@dataclass(frozen=True)
class World:
    """One poll's view of the helpers and the key."""

    helpers: tuple[keyuse.HelperProc, ...]
    look: keyuse.Look


def read_world(tl: TurnList, uid: int, debounce: keyuse.Debounce) -> World:
    look = keyuse.look(tl.entries(), uid, debounce=debounce)
    return World(helpers=tuple(keyuse.helper_procs(look.table, uid)), look=look)


class Session:
    """One request's decisions. States: "starting" (shown, not claimed yet: it may still hide),
    "waiting" (hidden), "turn" (shown for good), "cancelled" (asked the card to cancel), "done"."""

    def __init__(self, tl: TurnList, entry: PolkitEntry, *, may_hide: tuple[bool, str],
                 notice: notices.WaitingNotice, emit: Callable[[dict[str, object]], None],
                 now: Callable[[], float] = time.time, claim_wait: float | None = None,
                 cancel_ack: float | None = None, quiet: Callable[[], bool] | None = None) -> None:
        self.tl: TurnList = tl
        # stdin has nothing unread: checked after the scan, right before a claim. Quickshell ends a
        # flow (our EOF) before it starts the next one, so a helper seen in a scan taken while
        # stdin was still quiet cannot be the next request's.
        self.quiet: Callable[[], bool] = quiet or (lambda: True)
        self.entry: PolkitEntry = entry
        self.may_hide: tuple[bool, str] = may_hide
        self.notice: notices.WaitingNotice = notice
        self.emit: Callable[[dict[str, object]], None] = emit
        self.now: Callable[[], float] = now
        self.claim_wait: float = settings.seconds("claim_wait") if claim_wait is None else claim_wait
        self.cancel_ack: float = settings.seconds("cancel_ack") if cancel_ack is None else cancel_ack
        self.state: str = "starting"
        self.shown: tuple[str, int, str, str] | None = None
        self.cancel_at: float | None = None
        self.restart_at: float | None = None
        self.marked: bool = False
        self.finished: bool = False

    @property
    def seq(self) -> int:
        return self.entry["seq"]

    def _waited(self) -> float:
        return max(0.0, self.now() - self.entry["since"])

    def _say(self, state: str, *, place: int = 0, blocked_by: str = "", reason: str = "") -> None:
        if self.shown == (state, place, blocked_by, reason):
            return
        self.shown = (state, place, blocked_by, reason)
        self.emit({"state": state, "place": place, "blockedBy": blocked_by,
                   "waitedMs": round(self._waited() * 1000), "reason": reason})

    def _ours_hold_the_lock(self, world: World) -> bool:
        mine = {(pid, start) for pid, start, _ in self.entry["helpers"]}
        return any(u.use == "lock" and (u.pid, u.start) in mine for u in world.look.users)

    def _current_waiter_runs(self, world: World) -> bool:
        """The request's current helper (newest by pam_waiter.current_key) is alive and its root
        waiter runs under it: only then can a hidden card be sure the key does not prompt."""
        if not self.entry["helpers"]:
            return False
        pid, start, nr = max(self.entry["helpers"], key=lambda h: current_key((h[0], h[1], h[2])))
        return any(h.pid == pid and h.start == start and h.unit.nr == nr and h.waiter for h in world.helpers)

    def _may_claim(self) -> bool:
        """Only while this request can still have new helpers of its own: before the turn, or in it
        for `claim_wait` after a PAM restart (a wrong password). Never after a cancel or the end, so
        a finishing companion cannot take the next request's helper."""
        if self.state in ("starting", "waiting"):
            return True
        return self.state == "turn" and self.restart_at is not None and self.now() - self.restart_at < self.claim_wait

    def go(self, reason: str) -> None:
        """The turn for good: the card shows (the waiter sees state "turn" and runs pam_u2f)."""
        self.state = "turn"
        self.tl.update_polkit(self.seq, state="turn")
        self._say("turn", reason=reason)
        self.notice.close(wait=False)

    def show(self, reason: str) -> None:
        """Shown for now (not claimed yet, or its waiter not seen yet); it may still hide."""
        self.state = "starting"
        self._say("turn", reason=reason)
        self.notice.close(wait=False)

    def cancel(self, reason: str, v: Verdict | None = None, taker: str = "") -> None:
        """Ask the card to cancel the flow; `cancelled: true` follows when the flow has ended."""
        if self.state in ("cancelled", "done"):
            return
        self.state = "cancelled"
        self.cancel_at = self.now()
        label, requester = self.entry["label"], self.entry["requester"]
        if reason == "limit" and v is not None:
            events.event("polkit-limit", notices.limit_summary(self.entry, v, self._waited()), label, requester)
        elif reason == "taken":
            events.event("polkit-taken", notices.taken_summary(self.entry, taker), label, requester)
        self._say("cancelled", blocked_by=notices.blocker(v) if v is not None else taker, reason=reason)
        self.notice.close(wait=False)

    def _mark_cancelled(self) -> None:
        if not self.marked:
            self.marked = True
            self.tl.update_polkit(self.seq, cancelled=True, ended=self.now())

    def _claim(self, world: World, state: PolkitState | None = None) -> None:
        if not self._may_claim() or not self.quiet():
            return
        agent = self.entry["agent"][0]
        found = self.tl.claim_helpers(self.seq, [(h.pid, h.start, h.unit.nr) for h in world.helpers
                                                 if h.unit.peer == agent], state=state)
        if found is not None:
            self.entry = found

    def tick(self, world: World) -> None:
        if self.finished:
            return
        if self.state == "cancelled":
            if self.cancel_at is not None and self.now() - self.cancel_at >= self.cancel_ack:
                self._mark_cancelled()
            return
        current = self.tl.get(self.seq)
        if current is not None and current["kind"] == "polkit" and current.get("cancel_requested", False):
            self.cancel("user")
            return
        if self.state == "turn":
            self._claim(world)
            taken = world.look.taken()
            if taken and self._ours_hold_the_lock(world):
                self.cancel("taken", taker=taken[0].name)
            return
        live = self.tl.live()
        me = next((e for e in live if e["seq"] == self.seq), None)
        if me is None or me["kind"] != "polkit" or is_tombstone(me):
            self.go("entry gone")
            return
        v = ready(me, live, busy=world.look.busy())
        if v.ready:
            self._claim(world, state="turn")
            self.go("ready")
            return
        self._claim(world)
        if self._ours_hold_the_lock(world):
            self.go("the key is in use by this request")
        elif not self.may_hide[0]:
            self.go(self.may_hide[1])
        elif not self._current_waiter_runs(world):
            if self._waited() < self.claim_wait:
                self.show("no helper with a running waiter claimed yet")
            else:
                self.go("no helper claimed" if not self.entry["helpers"] else "the PAM waiter is not running")
        elif self.now() >= self.entry["deadline"]:
            self.cancel("limit", v)
        else:
            self._wait(v)

    def _wait(self, v: Verdict) -> None:
        self.state = "waiting"
        self._say("waiting", place=v.place, blocked_by=notices.blocker(v))
        self.notice.update(self._waited(), notices.waiting_summary(self.entry, v.place),
                           notices.waiting_body(self.entry, v))

    def line(self, text: str) -> None:
        word = text.strip()
        if word == "pam" and self.state in ("starting", "waiting"):
            self.go("pam")
        elif word == "restart":
            self.restart_at = self.now()
        elif word == "cancel":
            self.cancel("user")

    def end(self) -> None:
        """stdin EOF: the flow really ended. A tombstone, the toast gone. Idempotent."""
        if self.finished:
            return
        self.finished = True
        self.notice.close()
        self.notice.join()
        if self.state == "cancelled":
            self._mark_cancelled()
        else:
            self.tl.update_polkit(self.seq, state="done", ended=self.now())

    def fail(self, reason: str) -> None:
        """An internal error, or SIGTERM, while the flow may still be live: show the card and stop,
        leaving the entry as it is (not a tombstone). The companion then exits; its waiter sees a
        dead companion and runs pam_u2f (exit 1); readers prune the entry once its helpers are gone."""
        if self.finished:
            return
        self.finished = True
        if reason:
            self._say("turn", reason=reason)
        with contextlib.suppress(Exception):
            self.notice.close()
            self.notice.join()


def prune_stale(tl: TurnList) -> None:
    """Toasts of companions that died without cleaning up (a plugin reload SIGKILLs them), and any
    other waiter's leftover toast (notices.sweep)."""
    for e in tl.entries():
        if e["kind"] == "polkit" and not is_tombstone(e) and not procs.alive(e["pid"], e["pid_start"]):
            events.dismiss(e["token"])
    notices.sweep()
    tl.live()


def read_first_line(fd: int, timeout: float) -> tuple[dict[str, str] | None, bytes]:
    """The start line, and whatever followed it in the same reads (the card may write `pam` or
    `cancel` right after it)."""
    deadline = time.monotonic() + timeout
    buf = b""
    while b"\n" not in buf and len(buf) < 8192:
        left = deadline - time.monotonic()
        if left <= 0:
            return None, b""
        ready_fds, _, _ = select.select([fd], [], [], left)
        if not ready_fds:
            return None, b""
        chunk = os.read(fd, 8192)
        if not chunk:
            break
        buf += chunk
    first, _, rest = buf.partition(b"\n")
    try:
        data: object = json.loads(first)
    except ValueError:
        return None, b""
    if not isinstance(data, dict):
        return None, b""
    fields = {str(k): str(v) for k, v in cast("dict[object, object]", data).items()}
    return (fields if fields.get("cookie") and fields.get("label") else None), rest


def split_lines(data: bytes) -> tuple[list[str], bytes]:
    """Complete lines, and what is left of an unfinished one."""
    *complete, rest = data.split(b"\n")
    return [c.decode(errors="replace") for c in complete], rest


def _emitter(out: int) -> Callable[[dict[str, object]], None]:
    def emit(message: dict[str, object]) -> None:
        with contextlib.suppress(OSError):
            os.write(out, (json.dumps(message) + "\n").encode())
    return emit


class Terminated(BaseException):
    """SIGTERM (the shell or the plugin going away): not the end of the flow."""


def _term(signum: int, frame: FrameType | None) -> None:
    raise Terminated


def run(stdin: int = 0, stdout: int = 1) -> int:
    emit = _emitter(stdout)
    first, pending = read_first_line(stdin, FIRST_LINE_WAIT)
    if first is None:
        emit({"state": "turn", "place": 0, "blockedBy": "", "waitedMs": 0, "reason": "no start line"})
        return 2
    signal.signal(signal.SIGTERM, _term)
    tl = TurnList()
    me = procs.stat(os.getpid())
    agent = procs.stat(os.getppid())
    if me is None or agent is None:
        emit({"state": "turn", "place": 0, "blockedBy": "", "waitedMs": 0, "reason": "no process"})
        return 1
    try:
        prune_stale(tl)
        token = notices.new_token()
        entry = tl.register_polkit(os.getpid(), first["label"], "", agent=(agent.pid, agent.start),
                                   token=token, limit=settings.seconds("polkit_limit"))
    except Exception as e:  # a companion that cannot register shows the card
        emit({"state": "turn", "place": 0, "blockedBy": "", "waitedMs": 0, "reason": f"no entry: {e}"})
        return 1
    click = [str(ENTRY), "cancel", "--seq", str(entry["seq"]), "--start", str(entry["pid_start"])]
    def quiet() -> bool:
        return not select.select([stdin], [], [], 0)[0]

    session = Session(tl, entry, may_hide=system_checks.may_hide(agent=agent.pid),
                      notice=notices.WaitingNotice(token, click), emit=emit, quiet=quiet)
    uid = os.getuid()
    debounce = keyuse.Debounce()
    watch = KeyWatch()
    eof = False
    try:
        lines, pending = split_lines(pending)
        for text in lines:
            session.line(text)
        while not session.finished:
            # stdin first: an EOF (the flow ended) must be seen before any helper is looked at, so
            # a finishing companion never claims the next request's helper.
            if select.select([stdin], [], [], 0)[0]:
                chunk = os.read(stdin, 4096)
                if not chunk:
                    eof = True
                    break
                lines, pending = split_lines(pending + chunk)
                for text in lines:
                    session.line(text)
            session.tick(read_world(tl, uid, debounce))
            watch.ensure(keys.watch_paths())
            fds = [stdin] + ([watch.fd] if watch.fd >= 0 else [])
            readable: list[int] = select.select(fds, [], [], settings.seconds("key_scan"))[0]
            if watch.fd in readable:
                watch.wait(0)
    except Terminated:
        session.fail("")
    except Exception as e:  # show the card; leave the entry for the waiter's fallback
        session.fail(f"error: {e}")
    finally:
        if eof:
            with contextlib.suppress(Exception):
                session.end()
        watch.close()
    return 0


def main() -> int:
    try:
        return run()
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
```

Modify `tools/key_survey.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/tools/key_survey.py b/tools/key_survey.py
index a95d072..50543e6 100755
--- a/tools/key_survey.py
+++ b/tools/key_survey.py
@@ -6,16 +6,22 @@ once a second, reads /proc/locks, the fd links of this user's processes and the
 unit names. Prints one JSON line whenever what it sees changes, and a summary per program at the
 end (Ctrl-C or --minutes). Nothing touches the key, PAM or polkit.
 
-    tools/key_survey.py [--minutes N]      the survey
-    tools/key_survey.py --probe [--runs N]  time a full key scan (the companion does one per poll)
+    tools/key_survey.py [--minutes N]          the survey
+    tools/key_survey.py --probe [--runs N]      time a full key scan (the companion does one per poll)
+    tools/key_survey.py --companion [--runs N]  time this tree's companion from its start to its first
+                                                line (test mode, a temporary runtime: nothing real is
+                                                registered), the brief show of a card that must wait
 """
 
 from __future__ import annotations
 
 import argparse
 import json
+import os
 import statistics
+import subprocess
 import sys
+import tempfile
 import time
 from dataclasses import dataclass, field
 from pathlib import Path
@@ -129,14 +135,45 @@ def probe(runs: int) -> int:
     return 0
 
 
+def _stats(times: list[float]) -> dict[str, float]:
+    return {"min_ms": round(min(times), 1), "median_ms": round(statistics.median(times), 1),
+            "max_ms": round(max(times), 1)}
+
+
+def probe_companion(runs: int) -> int:
+    """Start `auth-turn polkit-session` the way the card does and time its first stdout line."""
+    entry = Path(__file__).resolve().parent.parent / "bin/auth-turn"
+    times: list[float] = []
+    with tempfile.TemporaryDirectory(prefix="c2-companion-probe-") as d:
+        env = {**os.environ, "OMARCHY_AUTH_PROMPTS_TEST": "1", "OMARCHY_AUTH_PROMPTS_RUNTIME": f"{d}/rt",
+               "OMARCHY_AUTH_PROMPTS_STATE": f"{d}/state"}
+        for _ in range(runs):
+            began = time.perf_counter()
+            child = subprocess.Popen([str(entry), "polkit-session"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
+                                     stderr=subprocess.DEVNULL, env=env)
+            assert child.stdin is not None
+            assert child.stdout is not None
+            child.stdin.write(b'{"cookie": "probe", "label": "probe"}\n')
+            child.stdin.flush()
+            child.stdout.readline()
+            times.append((time.perf_counter() - began) * 1000)
+            child.stdin.close()
+            child.wait(timeout=30)
+    print(json.dumps({"companion_runs": runs, **_stats(times)}))
+    return 0
+
+
 def main(argv: list[str]) -> int:
     p = argparse.ArgumentParser(prog="key_survey.py")
     p.add_argument("--minutes", type=float, default=0.0)
     p.add_argument("--probe", action="store_true")
+    p.add_argument("--companion", action="store_true")
     p.add_argument("--runs", type=int, default=20)
     args = p.parse_args(argv)
     if args.probe:
         return probe(max(1, int(args.runs)))
+    if args.companion:
+        return probe_companion(max(1, int(args.runs)))
     return survey(float(args.minutes))
 
 
```

- [ ] **Step 4: Run the tests and the gate**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_key_survey.py tests/test_polkit_session.py
make gate
make test
```

Expected: `make gate` clean; `make test`: `451 passed`, `153 model tests pass`, `77 askpass model tests pass`, `all passed`.

- [ ] **Step 5: Commit**

```bash
git add lib/auth_turn_cli.py lib/polkit_session.py tests/test_key_survey.py tests/test_polkit_session.py tools/key_survey.py
git commit -q -m "C2 task 10: the polkit companion: claims helpers, decides waiting/turn, limit, mid-request, tombstones

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

---

### Task 11: the polkit card: a companion per cookie, visibility follows PAM, hidden while waiting, input guard

`beginFlow` (which since `723039a` runs once per flow object, on `flowChanged` or
`authenticationRequestStarted`, whichever comes first) starts one companion per cookie, tied to
that flow object and never ended by `flowChanged`: it ends when its own flow completes (stdin EOF),
or when the flow object goes away. At plugin load, a flow that is already active is begun too.
The card shows at once; while the companion says `waiting` (claimed helper, running waiter),
`dialogVisible` is false: the `PanelWindow` is unmapped (no layer, scrim, focus or keyboard grab).
**Any PAM conversation event** (`isResponseRequired`, `inputPrompt`, `supplementaryMessage`,
`supplementaryIsError`, `responseVisible`, `failed`, `authenticationFailed`, or content already
there when the flow begins: `PolkitModel.pamSpoke`) shows the card at once and tells the companion
(`pam`). A wrong password also sends `restart`. **Every** appearance of a request's card — its
first show, the brief show before it hides, a show after a hidden wait — ignores keys for 400 ms,
then clears its field (v3, re-review N3: an Escape typed into another window can never cancel the
request). The lock-screen check runs while
`polkitAgent.isActive`, hidden or not. A cancel from the companion closes without flashing a card
that was hidden. In its turn the card shows a queue line from `auth-turn list --json`. Without
`InstallPaths.authTurn`, or with a companion that dies, the card behaves as today.

v2: no hidden start window (`COMPANION_START_MS` is gone: controller ruling 2). The start line is
written as soon as the process object exists (`Process.write` is dropped until then) and always
before any other word (`startWritten`; system review m1). The safety wiring, which QML alone can
only syntax-check, is pinned by `tests/test_polkit_card_wiring.py`: every PAM signal handler calls
`root.pamEvent()`, `beginFlow` checks `pamSpoke`, one companion per cookie, the cookie on stdin,
no window while hidden, the lock check while active, the input guard on keys and submit
(fidelity F-4). It runs for real only in Tasks 17 and 18.

**Files:**
- Modify: `install.py`
- Create: `polkit-dialog/InstallPaths.js`
- Modify: `polkit-dialog/PolkitAgent.qml`
- Modify: `polkit-dialog/PolkitModel.js`
- Test (modify): `polkit-dialog/test-model.js`
- Test (modify): `tests/test_install.py`
- Test (create): `tests/test_polkit_card_wiring.py`

**Interfaces:**
- Consumes: `auth-turn polkit-session` (Task 10 protocol), `auth-turn list --json`, Quickshell `AuthFlow` (`cookie`, `message`, `actionId`, `isCompleted`, change signals), Quickshell `Process` (`write`, `stdinEnabled`, `running`, `started`), `PolkitModel.authorizationLabel`.
- Produces: `PolkitModel.js` `INPUT_GUARD_MS = 400`, `companionStartLine(cookie, message, actionId) -> string`, `companionMessage(line) -> object | null`, `cardVisible({previewing, closing, shownBeforeClose, active, pamSeen, companion}) -> bool`, `pamSpoke(flow) -> bool`, `inputGuardMs() -> number`, `queueEntries(text)`, `nextLine(entries)`, `previewState(p).queue`, `cardMessages({..., queue})`; `polkit-dialog/InstallPaths.js` (`var authTurn = ""`); `install.PLUGIN_GENERATED["ntw.polkit"]["InstallPaths.js"]`. QML: properties `companionState`, `pamSeen`, `inputGuard`, `shownBeforeClose`, `companions`, `queueText`; functions `startCompanion(flow)`, `currentCompanion()`, `companionSaid(cookie, line)`, `companionExited(cookie)`, `pamEvent()`, `cancelFromCompanion(reason)`, `startClosing()`, `armInputGuard()`; component `companionComponent` (`writeStart()`, `send(word)`, `finish()`, properties `said`, `startWritten`).

- [ ] **Step 1: Write the failing tests**

Modify `polkit-dialog/test-model.js` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/polkit-dialog/test-model.js b/polkit-dialog/test-model.js
index 6da1c73..d2d21c7 100644
--- a/polkit-dialog/test-model.js
+++ b/polkit-dialog/test-model.js
@@ -234,4 +234,38 @@ check(m.friendlyName("fido2-token", 9), "fido2-token", "fido2 tool by its own na
 check(m.friendlyName("bitwarden", 9), "bitwarden (pid 9)", "unknown: name and pid")
 check(m.friendlyName("bitwarden"), "bitwarden", "unknown without a pid")
 
+// C2: the companion protocol, visibility follows PAM, the input guard, the queue line
+const start = JSON.parse(m.companionStartLine("c0ok1e", "Authentication is needed to run `/usr/bin/true' as the super user", "org.freedesktop.policykit.exec"))
+check(start.cookie, "c0ok1e", "start line carries the cookie")
+check(start.label, "Authorize running '/usr/bin/true'", "start line carries the label")
+check(m.companionStartLine("c", "x", "a").slice(-1), "\n", "one line")
+check(m.companionMessage('{"state":"waiting","place":2,"blockedBy":"Brave (brave, pid 4120)","waitedMs":1800}').place, 2, "waiting parsed")
+check(m.companionMessage('{"state":"bogus"}'), null, "unknown state ignored")
+check(m.companionMessage("not json"), null, "garbage ignored")
+const vis = (o) => m.cardVisible(Object.assign({previewing: false, closing: false, shownBeforeClose: false,
+  active: true, pamSeen: false, companion: ""}, o))
+check(vis({}), true, "nothing said yet: shown (no hidden period before the claim)")
+check(vis({companion: "waiting"}), false, "waiting: no window")
+check(vis({companion: "waiting", pamSeen: true}), true, "a PAM message while waiting shows the card")
+check(vis({companion: "turn"}), true, "turn: shown")
+check(vis({companion: "none"}), true, "no companion: today's behaviour")
+check(vis({companion: "cancelled"}), false, "cancelled while hidden: never flashes")
+check(vis({active: false}), false, "no request")
+check(vis({closing: true, shownBeforeClose: false}), false, "closing a hidden request: no flash")
+check(vis({closing: true, shownBeforeClose: true, active: false}), true, "closing a shown card: fades as today")
+check(vis({previewing: true, active: false}), true, "preview")
+check(vis({companion: "turn"}) && !vis({companion: "waiting"}), true, "show, then hide once claimed")
+check(m.pamSpoke(null), false, "no flow")
+check(m.pamSpoke({isResponseRequired: false, inputPrompt: "", supplementaryMessage: "", failed: false}), false, "silent flow")
+check(m.pamSpoke({isResponseRequired: true}), true, "a prompt")
+check(m.pamSpoke({inputPrompt: "Password: "}), true, "a prompt text")
+check(m.pamSpoke({supplementaryMessage: "Please touch the FIDO authenticator."}), true, "the cue")
+check(m.pamSpoke({failed: true}), true, "a failure")
+check(m.inputGuardMs(), 400, "every appearance of a request's card is guarded")
+const queue = '{"entries":[{"seq":1,"kind":"polkit","state":"turn","label":"a","requester":"r"},{"seq":2,"kind":"ssh","state":"waiting","label":"root@h","requester":"claude (pid 1)"},{"seq":3,"kind":"pkexec","state":"waiting","label":"pkexec x","requester":""}]}'
+check(m.nextLine(m.queueEntries(queue)), "Next: root@h (claude (pid 1)) · +1 more", "queue line")
+check(m.nextLine(m.queueEntries("garbage")), "", "no queue line")
+check(m.previewState({mode: "password", queue: [{state: "waiting", label: "root@h", requester: "x"}]}).queue, "Next: root@h (x)", "preview queue line")
+checkDeep(m.cardMessages({queue: "Next: root@h (x)"}), [{text: "Next: root@h (x)", level: "muted"}], "queue line under the card")
+
 console.log(passed + " model tests pass")
```

Modify `tests/test_install.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/tests/test_install.py b/tests/test_install.py
index 3ac3373..7e7c512 100644
--- a/tests/test_install.py
+++ b/tests/test_install.py
@@ -381,6 +381,15 @@ def test_askpass_plugin_calls_the_installed_auth_turn(home: Path) -> None:
     assert 'import "InstallPaths.js" as InstallPaths' in shell_qml
 
 
+def test_polkit_plugin_starts_the_installed_companion(home: Path) -> None:
+    install.install("t1", home=home, out=Out())
+    paths = home / ".config/omarchy/plugins/ntw.polkit/InstallPaths.js"
+    assert paths.read_text() == f'// Written by install.py: the installed launchers.\nvar authTurn = "{home}/.local/bin/auth-turn"\n'
+    qml = (home / ".config/omarchy/plugins/ntw.polkit/PolkitAgent.qml").read_text()
+    assert 'import "InstallPaths.js" as InstallPaths' in qml
+    assert '[InstallPaths.authTurn, "polkit-session"]' in qml
+
+
 
 USER_CONFIG = "Host lab jump\n  HostName 127.0.0.9\n  User root\n\nHost *.example\n  User nobody\n"
 
```

Create `tests/test_polkit_card_wiring.py`:

```python
"""The polkit card's QML wiring that the safety rules rest on (plan review F-4): QML runs only in
the live shell, so these read PolkitAgent.qml and pin what each handler must call."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

QML = (Path(__file__).resolve().parent.parent / "polkit-dialog/PolkitAgent.qml").read_text()


def body(name: str) -> str:
    """The text of a QML/JS function or handler, up to the next one."""
    m = re.search(rf"function {name}\(|{name}:\s*\{{", QML)
    assert m is not None, name
    rest = QML[m.end():]
    nxt = re.search(r"\n\s*(function \w+\(|on\w+:\s*[\{\w])", rest)
    return rest[: nxt.start()] if nxt else rest


@pytest.mark.parametrize("handler", ["onIsResponseRequiredChanged", "onInputPromptChanged",
                                     "onResponseVisibleChanged", "onSupplementaryMessageChanged",
                                     "onSupplementaryIsErrorChanged", "onFailedChanged", "onAuthenticationFailed"])
def test_every_pam_conversation_signal_shows_the_card(handler: str) -> None:
    assert "root.pamEvent()" in body(handler)


def test_a_flow_that_already_spoke_shows_the_card_when_it_begins() -> None:
    begin = body("beginFlow")
    assert "PolkitModel.pamSpoke(polkitAgent.flow)" in begin
    assert begin.index("startCompanion(") < begin.index("PolkitModel.pamSpoke(")


def test_one_companion_per_cookie_and_flows_active_at_load() -> None:
    start = body("startCompanion")
    assert "if (companions[cookie]) return companions[cookie]" in start
    assert "Component.onCompleted: if (polkitAgent.isActive && polkitAgent.flow) beginFlow()" in QML


def test_the_cookie_travels_on_stdin_and_the_start_line_goes_first() -> None:
    assert 'command: [InstallPaths.authTurn, "polkit-session"]' in QML
    write_start = body("writeStart")
    assert write_start.index("proc.write(startLine)") < write_start.index("pending[i]")
    assert "if (startWritten) proc.write(word" in body("send")


def test_hidden_means_no_window_and_the_lock_check_runs_while_active() -> None:
    assert "visible: root.dialogVisible" in QML
    assert "running: polkitAgent.isActive && !root.closing && !root.previewing" in QML
    assert "if (previewing || closing || !polkitAgent.isActive) return" in body("blockWhileLocked")


def test_the_input_guard_blocks_keys_and_submit() -> None:
    assert "if (previewing || inputGuard) return" in body("submitResponse")
    assert QML.count("if (root.inputGuard) {") == 2
    assert "readOnly: root.submitted || root.errorFlash || root.inputGuard" in QML


def test_a_wrong_password_tells_the_companion() -> None:
    assert 'c.send("restart")' in body("onAuthenticationFailed")


def test_every_appearance_of_a_requests_card_is_guarded() -> None:
    """Rereview N3: the first show (and the brief show before a hide) takes the keyboard too."""
    assert "armInputGuard()" in body("beginFlow")
    assert "armInputGuard()" in body("onDialogVisibleChanged")
    assert "Keys.priority: Keys.BeforeItem" in QML
```

- [ ] **Step 2: Run them to see them fail**

```bash
(cd polkit-dialog && node test-model.js)
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_install.py tests/test_polkit_card_wiring.py
```

Expected: FAIL — `TypeError: m.companionStartLine is not a function`; 15 failed: `test_polkit_plugin_starts_the_installed_companion` (no `InstallPaths.js` in the installed `ntw.polkit`) and the wiring tests (no `pamEvent`, `startCompanion`, `writeStart` in the C1 card).

- [ ] **Step 3: Implement**

Modify `install.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/install.py b/install.py
index 15db45b..c7cb0f9 100755
--- a/install.py
+++ b/install.py
@@ -98,6 +98,9 @@ PLUGIN_GENERATED: dict[str, dict[str, str]] = {
     "ntw.ssh-askpass": {
         "InstallPaths.js": "// Written by install.py: the installed launchers.\nvar authTurn = \"{bin}/auth-turn\"\n",
     },
+    "ntw.polkit": {
+        "InstallPaths.js": "// Written by install.py: the installed launchers.\nvar authTurn = \"{bin}/auth-turn\"\n",
+    },
 }
 # Files under HOME rendered from a release template, "@BIN@" replaced by ~/.local/bin.
 HOME_TEMPLATES: dict[str, str] = {
```

Create `polkit-dialog/InstallPaths.js`:

```javascript
// Absolute paths of the installed launchers. install.py writes this file into the installed
// plugin copy; this repo version is empty, so a card loaded from the repo starts no companion
// (no turns: today's behaviour) and shows no queue line.
var authTurn = ""
```

Modify `polkit-dialog/PolkitAgent.qml` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/polkit-dialog/PolkitAgent.qml b/polkit-dialog/PolkitAgent.qml
index 86d3210..76eda07 100644
--- a/polkit-dialog/PolkitAgent.qml
+++ b/polkit-dialog/PolkitAgent.qml
@@ -6,6 +6,7 @@ import Quickshell.Wayland
 import qs.Commons
 import qs.Ui
 import "PolkitModel.js" as PolkitModel
+import "InstallPaths.js" as InstallPaths
 
 Item {
   id: root
@@ -65,7 +66,20 @@ Item {
   property bool previewing: false
   property var previewOpts: PolkitModel.previewOptions({})
   property var previewSaved: ({})
-  readonly property bool dialogVisible: polkitAgent.isActive || closing || previewing
+  // C2: each request has a companion (auth-turn polkit-session, one per cookie) that decides whether
+  // its card is up. The card shows at once; it hides only while the companion says "waiting" (its
+  // helper claimed and the root waiter seen running): no layer, scrim, focus or keyboard grab then.
+  // Any PAM conversation event shows the card at once, whatever the companion says
+  // (PolkitModel.cardVisible): PAM speaks only after the root waiter let pam_u2f run or skipped it.
+  property string companionState: ""
+  property bool pamSeen: false
+  property bool inputGuard: false
+  property bool shownBeforeClose: false
+  property var companions: ({})
+  property string queueText: ""
+  readonly property bool dialogVisible: PolkitModel.cardVisible({previewing: previewing, closing: closing,
+    shownBeforeClose: shownBeforeClose, active: polkitAgent.isActive, pamSeen: pamSeen,
+    companion: companionState})
   // We show one method at a time. Fingerprint owns the dialog while PAM is
   // waiting on the reader (lid open, sensor enrolled); the moment PAM asks for
   // a password — including immediately when the lid is shut and the clamshell
@@ -154,7 +168,8 @@ Item {
   readonly property int inputCardWidth: Math.min(Style.space(460), panel.width - Style.gapsOut * 2)
   readonly property int cardWidth: waitingMode ? cardHeight : inputCardWidth
   readonly property var messages: PolkitModel.cardMessages({status: statusText, showStatus: showStatusText,
-                                                            note: passwordNote, showNote: showPasswordNote})
+                                                            note: passwordNote, showNote: showPasswordNote,
+                                                            queue: queueText})
 
   function linear(c) {
     return c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4)
@@ -202,6 +217,7 @@ Item {
     securityKeyOtherHolder = ""
     securityKeyInUseBy = ""
     securityKeyRiskyOpener = ""
+    queueText = ""
     passwordInput.text = ""
   }
 
@@ -265,6 +281,7 @@ Item {
     securityKeyOrphanSeen = st.orphanLabel !== ""
     cancelledLabel = st.orphanLabel
     errorFlash = st.failed
+    queueText = st.queue
     previewing = true
     Qt.callLater(refocus)
     return "ok"
@@ -319,11 +336,186 @@ Item {
     passwordInput.text = ""
     refreshLidState()
     requestStartedMs = Date.now()
+    pamSeen = false
+    armInputGuard()
+    var companion = startCompanion(polkitAgent.flow)
+    companionState = companion ? companion.said : "none"
     refreshSecurityKeyDevices()
     syncFromFlow()
+    // Quickshell starts PAM before QML hears of the request: it may have spoken already.
+    if (PolkitModel.pamSpoke(polkitAgent.flow)) pamEvent()
     Qt.callLater(refocus)
   }
 
+  // One companion per request cookie, tied to that flow object and never ended by flowChanged: it
+  // ends when its own flow completes (stdin EOF). The cookie and label go on stdin, never argv.
+  function startCompanion(flow) {
+    if (!flow || InstallPaths.authTurn === "") return null
+    var cookie = String(flow.cookie || "")
+    if (cookie === "") return null
+    if (companions[cookie]) return companions[cookie]
+    var c = companionComponent.createObject(root, {flowObj: flow, cookie: cookie,
+      startLine: PolkitModel.companionStartLine(cookie, flow.message, flow.actionId)})
+    if (!c) return null
+    var map = companions
+    map[cookie] = c
+    companions = map
+    return c
+  }
+
+  function currentCompanion() {
+    var flow = polkitAgent.flow
+    return flow ? companions[String(flow.cookie || "")] || null : null
+  }
+
+  function companionSaid(cookie, line) {
+    var msg = PolkitModel.companionMessage(line)
+    var c = companions[cookie]
+    if (!msg || !c) return
+    c.said = msg.state
+    var flow = polkitAgent.flow
+    if (!flow || String(flow.cookie || "") !== cookie) return
+    if (msg.state === "cancelled") cancelFromCompanion(msg.reason)
+    else companionState = msg.state
+  }
+
+  function companionExited(cookie) {
+    var c = companions[cookie]
+    if (!c) return
+    var map = companions
+    delete map[cookie]
+    companions = map
+    c.destroy()
+    // A companion that died while its card was hidden: show the card (today's behaviour).
+    var flow = polkitAgent.flow
+    if (flow && String(flow.cookie || "") === cookie && (companionState === "" || companionState === "waiting"))
+      companionState = "none"
+  }
+
+  // A PAM conversation event (a prompt, an info or error message, a failure): the card shows at
+  // once, and the companion hears of it so its state becomes "turn".
+  function pamEvent() {
+    if (pamSeen || !polkitAgent.isActive) return
+    pamSeen = true
+    var c = currentCompanion()
+    if (c) c.send("pam")
+  }
+
+  // The companion cancels (its limit, an outside program taking the key mid-request, a click on
+  // the waiting notification): cancel the flow; it writes `cancelled` once the flow has ended.
+  function cancelFromCompanion(reason) {
+    if (closing) return
+    console.log("omarchy polkit: request cancelled by its companion: " + reason)
+    passwordInput.text = ""
+    submitted = false
+    startClosing()
+    companionState = "cancelled"
+    var flow = polkitAgent.flow
+    if (flow) flow.cancelAuthenticationRequest()
+  }
+
+  // Closing keeps a shown card up for the fade; a hidden one never flashes.
+  function startClosing() {
+    shownBeforeClose = dialogVisible
+    closing = true
+    closeTimer.restart()
+  }
+
+  // Each time a request's card appears (its first show, the brief show before it hides, a show
+  // after a hidden wait) it ignores keys for a moment, then clears its field: typing meant for
+  // another window never lands in it, and an Escape meant elsewhere never cancels the request.
+  function armInputGuard() {
+    inputGuard = true
+    inputGuardTimer.interval = PolkitModel.inputGuardMs()
+    inputGuardTimer.restart()
+  }
+
+  onDialogVisibleChanged: {
+    if (!dialogVisible || previewing || closing || !polkitAgent.isActive) return
+    armInputGuard()
+    Qt.callLater(refocus)
+  }
+
+  Timer {
+    id: inputGuardTimer
+    interval: PolkitModel.INPUT_GUARD_MS
+    repeat: false
+    onTriggered: {
+      root.inputGuard = false
+      passwordInput.text = ""
+    }
+  }
+
+  Component {
+    id: companionComponent
+
+    Item {
+      id: companion
+      property var flowObj: null
+      property string cookie: ""
+      property string startLine: ""
+      property string said: ""   // the last state it said (an Item's own `state` is taken)
+      property bool ended: false
+      property bool startWritten: false
+      property var pending: []
+
+      // The start line goes first, then any word sent before it (a PAM event or a cancel can come
+      // before the process has started): Process.write is dropped until the process exists.
+      function writeStart() {
+        if (startWritten || !proc.running) return
+        startWritten = true
+        proc.write(startLine)
+        for (var i = 0; i < pending.length; i++) proc.write(pending[i] + "\n")
+        pending = []
+        if (ended) proc.stdinEnabled = false
+      }
+
+      function send(word) {
+        if (ended) return
+        if (startWritten) proc.write(word + "\n")
+        else pending = pending.concat([word])
+      }
+
+      function finish() {
+        if (ended) return
+        ended = true
+        if (startWritten) proc.stdinEnabled = false   // EOF: the request is over
+      }
+
+      Process {
+        id: proc
+        command: [InstallPaths.authTurn, "polkit-session"]
+        stdinEnabled: true
+        stdout: SplitParser {
+          onRead: function(data) { root.companionSaid(companion.cookie, data) }
+        }
+        onStarted: companion.writeStart()
+        onExited: root.companionExited(companion.cookie)
+      }
+
+      Connections {
+        target: companion.flowObj
+        ignoreUnknownSignals: true
+        function onIsCompletedChanged() {
+          if (companion.flowObj && companion.flowObj.isCompleted) companion.finish()
+        }
+      }
+
+      // The flow object can go away without a last isCompleted change reaching us.
+      Timer {
+        interval: 1000
+        repeat: true
+        running: !companion.ended
+        onTriggered: if (!companion.flowObj || companion.flowObj.isCompleted) companion.finish()
+      }
+
+      Component.onCompleted: {
+        proc.running = true
+        writeStart()   // the process object exists at once unless the shell is still reloading
+      }
+    }
+  }
+
   // Switching between the waiting icon and the field hides the item that had
   // focus (e.g. "Wrong" clears back to the key icon while PAM waits again), so
   // move focus explicitly or Escape stops reaching keyCatcher.
@@ -338,7 +530,7 @@ Item {
   }
 
   function submitResponse() {
-    if (previewing) return
+    if (previewing || inputGuard) return
     var flow = polkitAgent.flow
     if (!flow || !flow.isResponseRequired) return
     pinSubmitted = pinRequested
@@ -359,7 +551,7 @@ Item {
   }
 
   function blockWhileLocked() {
-    if (previewing || closing || !dialogVisible) return
+    if (previewing || closing || !polkitAgent.isActive) return
     var label = authorizationLabel(currentMessage)
     console.log("omarchy polkit: request cancelled while the session is locked: " + label)
     blockedWhileLocked = blockedWhileLocked.concat([label])
@@ -396,9 +588,10 @@ Item {
     var flow = polkitAgent.flow
     passwordInput.text = ""
     submitted = false
-    closing = true
-    closeTimer.restart()
+    startClosing()
     if (flow) flow.cancelAuthenticationRequest()
+    var c = currentCompanion()
+    if (c) c.send("cancel")
   }
 
   function triggerFailureFeedback() {
@@ -461,9 +654,10 @@ Item {
     onFileChanged: reload()
   }
 
-  // Lock state while a dialog is open: at once when it opens, then every 500 ms, so a request
-  // arriving while locked is cancelled before pam_u2f reaches a key (~300 ms), and one left open when
-  // the screen locks is cancelled within half a second.
+  // Lock state while a request is active (hidden while it waits, too): at once when it begins, then
+  // every 500 ms, so a request arriving while locked is cancelled before pam_u2f reaches a key
+  // (~300 ms), one left open when the screen locks is cancelled within half a second, and a turn
+  // granted while locked never starts pam_u2f under the lock.
   Process {
     id: sessionLockProc
     command: ["omarchy-hyprland-session-locked"]
@@ -479,7 +673,7 @@ Item {
     interval: 500
     repeat: true
     triggeredOnStart: true
-    running: root.dialogVisible && !root.closing && !root.previewing
+    running: polkitAgent.isActive && !root.closing && !root.previewing
     onTriggered: if (!sessionLockProc.running) sessionLockProc.running = true
   }
 
@@ -652,6 +846,26 @@ Item {
     onTriggered: root.refreshSecurityKeyStatus()
   }
 
+  // The queue line: who waits behind this request, from the installed auth-turn (none from the repo).
+  Process {
+    id: queueProc
+    command: [InstallPaths.authTurn, "list", "--json"]
+    stdout: StdioCollector { id: queueOut; waitForEnd: true }
+    onExited: root.queueText = root.dialogVisible && !root.previewing ? PolkitModel.nextLine(PolkitModel.queueEntries(queueOut.text)) : ""
+  }
+
+  Timer {
+    interval: 1000
+    repeat: true
+    triggeredOnStart: true
+    running: root.dialogVisible && !root.previewing && !root.closing && InstallPaths.authTurn !== ""
+    onTriggered: if (!queueProc.running) queueProc.running = true
+  }
+
+  // A shell or plugin reload keeps an in-flight request, but authenticationRequestStarted does not
+  // fire again: begin it (and start its companion) here.
+  Component.onCompleted: if (polkitAgent.isActive && polkitAgent.flow) beginFlow()
+
   PolkitAgent {
     id: polkitAgent
     path: "/org/omarchy/PolkitAgent"
@@ -675,30 +889,36 @@ Item {
     target: polkitAgent.flow
 
     function onIsResponseRequiredChanged() {
+      root.pamEvent()
       root.syncFromFlow()
       if (!polkitAgent.flow || !polkitAgent.flow.isResponseRequired) passwordInput.text = ""
       Qt.callLater(root.refocus)
     }
 
-    function onInputPromptChanged() { root.syncFromFlow() }
-    function onResponseVisibleChanged() { root.syncFromFlow() }
-    function onSupplementaryMessageChanged() { root.syncFromFlow() }
-    function onFailedChanged() { root.syncFromFlow() }
+    function onInputPromptChanged() { root.pamEvent(); root.syncFromFlow() }
+    function onResponseVisibleChanged() { root.pamEvent(); root.syncFromFlow() }
+    function onSupplementaryMessageChanged() { root.pamEvent(); root.syncFromFlow() }
+    function onSupplementaryIsErrorChanged() { root.pamEvent() }
+    function onFailedChanged() { root.pamEvent(); root.syncFromFlow() }
 
     function onAuthenticationFailed() {
+      root.pamEvent()
+      // A wrong password: PAM starts again on the same request, with a new helper to claim.
+      var c = root.currentCompanion()
+      if (c) c.send("restart")
       root.syncFromFlow()
       root.triggerFailureFeedback()
     }
 
     function onAuthenticationSucceeded() {
-      root.closing = true
-      closeTimer.restart()
+      root.startClosing()
     }
 
+    // polkit cancelled the request (its client gave up, e.g. systemctl after 25 s): an end, not a
+    // limit; the companion's toast goes when its stdin closes.
     function onAuthenticationRequestCancelled() {
       root.checkOrphanAfterCancel()
-      root.closing = true
-      closeTimer.restart()
+      root.startClosing()
     }
   }
 
@@ -755,6 +975,10 @@ Item {
 
         Keys.priority: Keys.BeforeItem
         Keys.onPressed: function(event) {
+          if (root.inputGuard) {
+            event.accepted = true
+            return
+          }
           if (event.key === Qt.Key_Escape) {
             root.cancelRequest()
             event.accepted = true
@@ -831,10 +1055,14 @@ Item {
             passwordCharacter: "\u2022"
             color: root.errorFlash ? Color.polkit.textError : root.foreground
             cursorVisible: activeFocus && !root.submitted && !root.errorFlash
-            readOnly: root.submitted || root.errorFlash
+            readOnly: root.submitted || root.errorFlash || root.inputGuard
             enabled: root.dialogVisible
             onAccepted: root.submitResponse()
             Keys.onPressed: function(event) {
+              if (root.inputGuard) {
+                event.accepted = true
+                return
+              }
               if (event.key === Qt.Key_Escape) {
                 root.cancelRequest()
                 event.accepted = true
```

Modify `polkit-dialog/PolkitModel.js` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/polkit-dialog/PolkitModel.js b/polkit-dialog/PolkitModel.js
index 8639b4d..2a504a0 100644
--- a/polkit-dialog/PolkitModel.js
+++ b/polkit-dialog/PolkitModel.js
@@ -331,7 +331,8 @@ function previewState(p) {
     deviceCount: isFinite(n) && n >= 0 && n < 10 ? n : 1,
     otherHolder: mode === "waiting" ? previewText(p.otherHolder, 60) : "",
     inUseBy: mode === "password" ? previewText(p.inUseBy, 60) : "",
-    orphanLabel: mode === "waiting" ? previewText(p.orphanLabel, 120) : ""
+    orphanLabel: mode === "waiting" ? previewText(p.orphanLabel, 120) : "",
+    queue: Array.isArray(p.queue) ? previewText(nextLine(p.queue), 200) : ""
   }
 }
 
@@ -348,9 +349,80 @@ function cardMessages(o) {
   var out = []
   if (o.showStatus && String(o.status || "").length > 0) out.push({text: String(o.status), level: "muted"})
   if (o.showNote && String(o.note || "").length > 0) out.push({text: String(o.note), level: "muted"})
+  if (String(o.queue || "").length > 0) out.push({text: String(o.queue), level: "muted"})
   return out
 }
 
+// ---- C2: the companion (auth-turn polkit-session), one per request cookie ---------------------
+// The card stays without a window (no layer, scrim, focus or keyboard grab) while the companion
+// says "waiting". Any PAM conversation event shows it at once, whatever the companion says: PAM
+// speaks only after the root waiter has let pam_u2f run (or skipped it), so the key can never ask
+// for a touch behind a hidden card.
+var INPUT_GUARD_MS = 400          // every time a request's card appears: keys ignored, then field cleared
+var COMPANION_STATES = ["waiting", "turn", "cancelled", "done"]
+
+// The first stdin line: the cookie and the label (never argv, which every user can read).
+function companionStartLine(cookie, message, actionId) {
+  return JSON.stringify({cookie: String(cookie || ""), label: authorizationLabel(message),
+                         actionId: String(actionId || "")}) + "\n"
+}
+
+// One stdout line -> {state, place, blockedBy, waitedMs, reason}, or null for anything else.
+function companionMessage(line) {
+  var m
+  try { m = JSON.parse(String(line || "")) } catch (e) { return null }
+  if (!m || COMPANION_STATES.indexOf(m.state) === -1) return null
+  return {state: m.state, place: Number(m.place) || 0, blockedBy: String(m.blockedBy || ""),
+          waitedMs: Number(m.waitedMs) || 0, reason: String(m.reason || "")}
+}
+
+// Whether the card (its window) is up. companion: "" (started, nothing said yet), "none" (no
+// companion: not installed, failed), or the last state it said. Shown unless the companion says
+// "waiting" (it says so only with its helper claimed and the root waiter running) or is cancelling.
+function cardVisible(o) {
+  if (o.previewing) return true
+  if (o.closing) return !!o.shownBeforeClose
+  if (!o.active) return false
+  if (o.pamSeen) return true
+  return o.companion !== "waiting" && o.companion !== "cancelled"
+}
+
+// PAM has spoken on this flow: a prompt, an info or error message, a failure. The card wires every
+// flow change signal to this check (and runs it when a flow begins, since Quickshell starts PAM
+// before QML hears of the request).
+function pamSpoke(flow) {
+  if (!flow) return false
+  return !!flow.isResponseRequired || String(flow.inputPrompt || "") !== "" ||
+         String(flow.supplementaryMessage || "") !== "" || !!flow.failed
+}
+
+// Keys to ignore each time a request's card appears (its first show, the brief show before it
+// hides, a show after a hidden wait): a card that takes the keyboard while the user types
+// elsewhere must not take an Escape (it would cancel the request) or a password's first letters.
+function inputGuardMs() {
+  return INPUT_GUARD_MS
+}
+
+// Who waits behind this request: "Next: <label> (<requester>) · +N more" (twin of
+// AskpassModel.nextLine), from `auth-turn list --json`.
+function queueEntries(text) {
+  try {
+    var data = JSON.parse(String(text || ""))
+    return data && Array.isArray(data.entries) ? data.entries : []
+  } catch (e) {
+    return []
+  }
+}
+
+function nextLine(entries) {
+  var waiting = (entries || []).filter(function(e) { return e && e.state === "waiting" })
+  if (waiting.length === 0) return ""
+  var first = waiting[0]
+  var text = "Next: " + String(first.label || "") + (first.requester ? " (" + String(first.requester) + ")" : "")
+  if (waiting.length > 1) text += " · +" + (waiting.length - 1) + " more"
+  return text
+}
+
 // Display names for programs that use the security key, by the kernel's comm (cut to 15
 // characters). Twin of lib/names.py FRIENDLY (tests/test_names.py keeps them equal).
 var FRIENDLY_NAMES = {
@@ -378,6 +450,14 @@ function friendlyName(comm, pid) {
 
 if (typeof module !== "undefined") {
   module.exports = {
+    pamSpoke: pamSpoke,
+    INPUT_GUARD_MS: INPUT_GUARD_MS,
+    companionStartLine: companionStartLine,
+    companionMessage: companionMessage,
+    cardVisible: cardVisible,
+    inputGuardMs: inputGuardMs,
+    queueEntries: queueEntries,
+    nextLine: nextLine,
     FRIENDLY_NAMES: FRIENDLY_NAMES,
     friendlyName: friendlyName,
     promptLooksFingerprint: promptLooksFingerprint,
```

- [ ] **Step 4: Run the tests and the gate**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_install.py tests/test_polkit_card_wiring.py
make gate
make test
```

Also run `/usr/lib/qt6/bin/qmlformat polkit-dialog/PolkitAgent.qml >/dev/null && echo syntax-ok` (expect `syntax-ok`).

Expected: `make gate` clean; `make test`: `466 passed`, `181 model tests pass`, `77 askpass model tests pass`, `all passed`.

- [ ] **Step 5: Commit**

```bash
git add install.py polkit-dialog/InstallPaths.js polkit-dialog/PolkitAgent.qml polkit-dialog/PolkitModel.js polkit-dialog/test-model.js tests/test_install.py tests/test_polkit_card_wiring.py
git commit -q -m "C2 task 11: polkit card: companion per cookie, hidden while waiting, PAM events show it, input guard

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

---

### Task 12: the gate: ready rule, externals, terminal line, notification, click cancel, owners

The gate waits with the shared rule and the key scan instead of C1's busy check: it records itself
in its entry's `owners` (so its own `fido2-token -I` is ours) and a token; prints
`auth-turn: ssh <label> waits: security key in use by Brave` (or `waits for <the entry ahead>`)
once per change; posts the critical notification after 1.5 s (a click stops the ssh with
`auth-turn: cancelled`); at the limit (120 s of total waiting) stops the ssh with the C2 limit text
(`SSH login cancelled: Brave had your security key for 2 min`); and stores `pin_plug` with
`pin_retries` for the wrong-PIN check. An inotify open of a FIDO node ends a poll's sleep early. At start it sweeps toasts left by dead waiters (`notices.sweep`).

**Files:**
- Modify: `lib/gate.py`
- Test (modify): `tests/test_gate.py`

**Interfaces:**
- Consumes: `turns.ready/wait_turn/Verdict`, `keyuse.look/Debounce`, `notices` (`new_token`, `WaitingNotice`, `gate_line`, `waiting_summary`, `waiting_body`, `limit_summary`, `span`), `events.event`, `keywatch.KeyWatch`, `keys.watch_paths`, `keys.single_device_reading`.
- Produces: `gate._wait(tl, seq, ssh, label, token, turn_timeout) -> tuple[str, Verdict | None]`; entries of ssh logins carry `owners` (the gate), `token`, `pin_plug`; `gate.ENTRY` (the release's `bin/auth-turn`, also the notification click target).

- [ ] **Step 1: Write the failing tests**

Modify `tests/test_gate.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/tests/test_gate.py b/tests/test_gate.py
index 97b4c2d..adfa866 100644
--- a/tests/test_gate.py
+++ b/tests/test_gate.py
@@ -5,6 +5,7 @@ from __future__ import annotations
 import json
 import os
 import socket
+import time
 from typing import TYPE_CHECKING
 
 import gate
@@ -13,6 +14,7 @@ import pytest
 import turns
 
 if TYPE_CHECKING:
+    from collections.abc import Sequence
     from pathlib import Path
 
     from conftest import FakeSystem
@@ -213,17 +215,125 @@ def test_control_master_created_while_queued_takes_no_turn(fake: FakeSystem, cal
     assert not any(line.startswith("watchdog") for line in calls.log)
 
 
-def test_timeout_stops_the_login(fake: FakeSystem, calls: Calls, monkeypatch: pytest.MonkeyPatch,
-                                 tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
+FIDO = bytes([0x06, 0xD0, 0xF1, 0x09, 0x01])
+
+
+def key_user(fake: FakeSystem, tmp_path: Path, pid: int, comm: str, *, lock: bool = False, ppid: int = 1) -> None:
+    """A process of this test (it counts in test mode) with the fake key open, holding its flock or not."""
+    node = fake.dev / "hidraw2"
+    if not node.exists():
+        fake.hidraw("hidraw2", FIDO)
+    fake.process(pid, comm, ppid=ppid, fds={"5": node}, env={"OMARCHY_AUTH_PROMPTS_RUNTIME": str(tmp_path / "rt")})
+    if lock:
+        locks = fake.proc / "locks"
+        locks.write_text(locks.read_text() + f"9: FLOCK ADVISORY WRITE {pid} {fake.lock_key(node)} 0 EOF\n")
+
+
+@pytest.fixture
+def fast(monkeypatch: pytest.MonkeyPatch) -> None:
+    monkeypatch.setenv("OMARCHY_AUTH_TURN_WAITER_POLL", "0.05")
+
+
+@pytest.mark.usefixtures("fast")
+def test_timeout_stops_the_login_and_names_the_program(fake: FakeSystem, calls: Calls, tmp_path: Path,
+                                                         capsys: pytest.CaptureFixture[str]) -> None:
     chain(fake, ["ssh", "old-tower"])
-    fake.process(990, "ssh-sk-helper", env={"OMARCHY_AUTH_PROMPTS_RUNTIME": str(tmp_path / "rt")})
+    key_user(fake, tmp_path, 4120, "brave")
     tl = turns.TurnList()
     assert run_gate(tl, timeout=0.3) == 1
     assert calls.stopped == [902]
     assert tl.snapshot() == []
-    assert "waits for a polkit prompt or another security-key login" in capsys.readouterr().err
+    err = capsys.readouterr().err
+    assert "auth-turn: ssh root@office-tower-omarchy waits: security key in use by Brave" in err
+    assert err.count("waits:") == 1                               # said once, not on every poll
     logged = json.loads((tmp_path / "state/events.log").read_text().splitlines()[-1])
-    assert (logged["kind"], logged["action"]) == ("ssh-turn-timeout", "SSH root@office-tower-omarchy")
+    assert (logged["kind"], logged["action"]) == ("ssh-turn-timeout", "SSH login to root@office-tower-omarchy")
+
+
+@pytest.mark.usefixtures("fast")
+def test_a_notification_click_cancels_a_waiting_login(fake: FakeSystem, calls: Calls, tmp_path: Path,
+                                                      monkeypatch: pytest.MonkeyPatch,
+                                                      capsys: pytest.CaptureFixture[str]) -> None:
+    chain(fake, ["ssh", "old-tower"])
+    key_user(fake, tmp_path, 4120, "brave")
+    tl = turns.TurnList()
+    real_ready = gate.ready
+
+    def ready_then_click(me: turns.AnyEntry, live: list[turns.AnyEntry], busy: Sequence[turns.KeyBusy] = (),
+                         helpers: Sequence[turns.KeyBusy] = ()) -> turns.Verdict:
+        tl.request_cancel(me["seq"], me["pid_start"])             # auth-turn cancel, from the toast
+        return real_ready(me, live, busy, helpers)
+
+    monkeypatch.setattr(gate, "ready", ready_then_click)
+    assert run_gate(tl, timeout=5) == 1
+    assert calls.stopped == [902]
+    assert tl.snapshot() == []
+    assert "auth-turn: cancelled" in capsys.readouterr().err
+
+
+@pytest.mark.usefixtures("fast")
+def test_waiting_notification_is_critical_with_a_token_and_a_click(fake: FakeSystem, calls: Calls, tmp_path: Path,
+                                                                    monkeypatch: pytest.MonkeyPatch) -> None:
+    chain(fake, ["ssh", "old-tower"])
+    key_user(fake, tmp_path, 4120, "brave")
+    sent, shell = tmp_path / "notify.log", tmp_path / "shell.log"
+    (tmp_path / "notify").write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" >> {sent}\necho 31\n')
+    (tmp_path / "shell").write_text(f'#!/bin/sh\necho "$@" >> {shell}\n')
+    for stub in ("notify", "shell"):
+        (tmp_path / stub).chmod(0o755)
+    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(tmp_path / "notify"))
+    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SHELL", str(tmp_path / "shell"))
+    monkeypatch.setenv("OMARCHY_AUTH_TURN_NOTICE_GRACE", "0.1")
+    run_gate(turns.TurnList(), timeout=0.5)
+    args = sent.read_text().splitlines()
+    assert args[:5] == ["--app-name", "omarchy-action", "-p", "-u", "critical"]
+    summary = args[5]
+    assert summary.startswith("SSH login waiting · next in line · auth-")
+    token = summary.rsplit(" · ", 1)[1]
+    assert args[6].startswith("SSH login to root@office-tower-omarchy — your security key is in use by Brave.")
+    assert args[7:9] == ["--exec", str(gate.ENTRY)]
+    assert args[9:] == ["cancel", "--seq", args[11], "--start", "777"]
+    assert f"notifications dismiss {token}" in shell.read_text()       # taken down at the limit
+
+
+def test_records_owner_token_and_plug(fake: FakeSystem, calls: Calls, monkeypatch: pytest.MonkeyPatch) -> None:
+    chain(fake, ["ssh", "old-tower"])
+
+    def reading() -> keys.Reading:
+        return keys.Reading("/dev/hidraw2", 8, "/sys/usb1/1-4", "boot:1:7")
+
+    monkeypatch.setattr(keys, "single_device_reading", reading)
+    tl = turns.TurnList()
+    run_gate(tl)
+    [entry] = tl.snapshot()
+    assert entry["kind"] == "ssh"
+    assert entry.get("owners") == [[os.getpid(), 100]]
+    assert entry.get("pin_plug") == "boot:1:7"
+    assert str(entry.get("token", "")).startswith("auth-")
+
+
+@pytest.mark.usefixtures("fast")
+def test_own_and_polite_key_users_never_hold_the_login_back(fake: FakeSystem, calls: Calls, tmp_path: Path) -> None:
+    chain(fake, ["ssh", "old-tower"])
+    key_user(fake, tmp_path, 990, "fido2-token", lock=True, ppid=os.getpid())   # the gate's own read
+    key_user(fake, tmp_path, 991, "fido2-token")                                # queueing on the lock
+    tl = turns.TurnList()
+    started = time.monotonic()
+    run_gate(tl, timeout=5)
+    assert time.monotonic() - started < 2
+    assert [e["state"] for e in tl.snapshot()] == ["active"]
+
+
+@pytest.mark.usefixtures("fast")
+def test_an_unlisted_polkit_helper_holds_the_login_back(fake: FakeSystem, calls: Calls, tmp_path: Path,
+                                                        capsys: pytest.CaptureFixture[str]) -> None:
+    chain(fake, ["ssh", "old-tower"])
+    fake.process(70, "polkit-agent-helper-1", uid=0,
+                 cgroup=f"0::/system.slice/x/polkit-agent-helper@41-81921-1139633_1113947-{os.getuid()}.service",
+                 env={"OMARCHY_AUTH_PROMPTS_RUNTIME": str(tmp_path / "rt")})
+    assert run_gate(turns.TurnList(), timeout=0.3) == 1
+    assert calls.stopped == [902]
+    assert "security key in use by a polkit request" in capsys.readouterr().err
 
 
 def test_replug_notice(fake: FakeSystem, calls: Calls, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
```

- [ ] **Step 2: Run them to see them fail**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_gate.py
```

Expected: FAIL — 5 failed: `test_timeout_stops_the_login_and_names_the_program` (C1's gate does not scan the key), the click and notification tests, `test_records_owner_token_and_plug` (no `owners`), `test_an_unlisted_polkit_helper_holds_the_login_back` (the C1 line).

- [ ] **Step 3: Implement**

Modify `lib/gate.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/lib/gate.py b/lib/gate.py
index bf7de5c..1748195 100644
--- a/lib/gate.py
+++ b/lib/gate.py
@@ -3,6 +3,13 @@
 Always returns 1 ("no match"), so the Match block never applies settings; any error, Ctrl-C
 included, also returns 1, so a broken gate leaves ssh exactly as without it. An entry registered
 before an error is removed again.
+
+It waits until the ready rule (turns.ready) lets its entry go: no live entry ahead or holding its
+turn, no outside program holding the key's lock or having it open (keyuse), no unlisted polkit
+helper. While it waits, the terminal says why, and after `notice_grace` a critical notification
+does; a click on it (auth-turn cancel) stops the ssh. At `turn_timeout` of total waiting the ssh is
+stopped and the user told who had the key. The gate records itself in the entry's `owners`, so its
+own fido2-token read is never mistaken for another program's.
 """
 
 from __future__ import annotations
@@ -15,20 +22,20 @@ import subprocess
 import sys
 from pathlib import Path
 
-import busy
 import events
 import keys
+import keyuse
+import notices
 import procs
 import settings
 import ssh_args
+from keywatch import KeyWatch
 from requester import describe
-from turns import AnyEntry, KeyBusy, TurnList, Verdict, ready, wait_turn
+from turns import AnyEntry, TurnList, Verdict, ready, wait_turn
 
 SSH = "/usr/bin/ssh"
 PYTHON = "/usr/bin/python3"
 ENTRY = Path(__file__).resolve().parent.parent / "bin/auth-turn"
-OTHER_KEY_USE = KeyBusy("a polkit prompt or another security-key login",
-                        "a polkit prompt or another security-key login")
 SHELLS = frozenset({"sh", "bash", "dash", "zsh", "fish", "nu", "auth-turn", "python3", "ksh", "mksh",
                     "ash", "csh", "tcsh", "xonsh", "elvish", "pwsh"})
 
@@ -109,6 +116,44 @@ def _log(seq: int, ssh: procs.Proc, label: str) -> None:
             fh.write(f"register {seq} {ssh.pid} {label}\n")
 
 
+def _wait(tl: TurnList, seq: int, ssh: procs.Proc, label: str, token: str,
+          turn_timeout: float) -> tuple[str, Verdict | None]:
+    """Wait for the turn; the terminal line, the notification, and the last verdict for the limit."""
+    uid = os.getuid()
+    notices.sweep()
+    debounce = keyuse.Debounce()
+    click = [str(ENTRY), "cancel", "--seq", str(seq), "--start", str(ssh.start)]
+    notice = notices.WaitingNotice(token, click)
+    watch = KeyWatch()
+    said: list[str] = []
+    last: list[Verdict] = []
+
+    def verdict(me: AnyEntry, live: list[AnyEntry]) -> Verdict:
+        look = keyuse.look(tl.entries(), uid, debounce=debounce)
+        return ready(me, live, busy=look.busy(), helpers=look.unlisted)
+
+    def waiting(v: Verdict, waited: float) -> None:
+        last[:] = [v]
+        line = notices.gate_line(label, v)
+        if not said or said[-1] != line:
+            said.append(line)
+            print(line, file=sys.stderr)
+        entry = tl.get(seq)
+        if entry is not None:
+            notice.update(waited, notices.waiting_summary(entry, v.place), notices.waiting_body(entry, v))
+
+    def sleep(interval: float) -> None:
+        watch.ensure(keys.watch_paths())
+        watch.wait(interval)
+
+    try:
+        outcome = wait_turn(tl, seq, timeout=turn_timeout, verdict=verdict, on_wait=waiting, sleep=sleep)
+    finally:
+        notice.close()
+        watch.close()
+    return outcome, (last[0] if last else None)
+
+
 def _gate(fallback_label: str, tl: TurnList, turn_timeout: float) -> None:
     ssh = find_ssh(os.getpid())
     if ssh is None:
@@ -126,36 +171,32 @@ def _gate(fallback_label: str, tl: TurnList, turn_timeout: float) -> None:
     seq = tl.register("ssh", ssh.pid, label, who)["seq"]
     try:
         _log(seq, ssh, label)
-        uid = os.getuid()
-
-        def verdict(me: AnyEntry, live: list[AnyEntry]) -> Verdict:
-            return ready(me, live, helpers=[OTHER_KEY_USE] if busy.for_ssh(uid, ssh.pid) else [])
-
-        announced: list[str] = []
-
-        def waiting(v: Verdict, waited: float) -> None:
-            if announced:
-                return
-            what = v.ahead["label"] if v.ahead else (v.busy.long_name if v.busy else OTHER_KEY_USE.long_name)
-            announced.append(what)
-            print(f"auth-turn: ssh {label} waits for {what}", file=sys.stderr)
-
-        outcome = wait_turn(tl, seq, timeout=turn_timeout, verdict=verdict, on_wait=waiting)
+        me = procs.stat(os.getpid())
+        token = notices.new_token()
+        tl.update(seq, token=token, add_owner=(me.pid, me.start) if me is not None else None)
+        outcome, last = _wait(tl, seq, ssh, label, token, turn_timeout)
         if outcome == "gone":
             return
+        if outcome == "cancelled":
+            tl.remove(seq)
+            print("auth-turn: cancelled", file=sys.stderr)
+            _stop_ssh(ssh.pid, ssh.start)
+            return
         if outcome == "turn" and control_master_alive(resolved):
             tl.remove(seq)  # a master came up while we queued: this ssh is a mux client, no auth
             return
         if outcome == "timeout":
+            entry = tl.get(seq)
             tl.remove(seq)
-            events.event("ssh-turn-timeout", "SSH login stopped", f"SSH {label}", who,
-                         detail=f"Another authentication prompt was open for {int(turn_timeout)} s.")
-            print(f"auth-turn: gave up after {int(turn_timeout)} s; stopping ssh {label}", file=sys.stderr)
+            if entry is not None:
+                summary = notices.limit_summary(entry, last or Verdict(ready=False, place=1), turn_timeout)
+                events.event("ssh-turn-timeout", summary, f"SSH login to {label}", who)
+            print(f"auth-turn: gave up after {notices.span(turn_timeout)}; stopping ssh {label}", file=sys.stderr)
             _stop_ssh(ssh.pid, ssh.start)
             return
         reading = keys.single_device_reading()
         if reading is not None:
-            tl.update(seq, pin_retries=reading.retries)
+            tl.update(seq, pin_retries=reading.retries, pin_plug=reading.plug)
             if keys.check_replug(reading):
                 events.event("ssh-pin-blocked", "Unplug and replug the security key", f"SSH {label}",
                              who, detail="Three wrong PINs in a row: the key refuses PINs until it is "
```

- [ ] **Step 4: Run the tests and the gate**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_gate.py
make gate
make test
```

Expected: `make gate` clean; `make test`: `471 passed`, `181 model tests pass`, `77 askpass model tests pass`, `all passed`.

- [ ] **Step 5: Commit**

```bash
git add lib/gate.py tests/test_gate.py
git commit -q -m "C2 task 12: ssh gate waits on the key scan, names the program, notifies, cancels on a click

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

---

### Task 13: the watchdog: owners, mid-request cancel, connect pauses the grace, wrong PIN inside the turn

During the turn the watchdog records itself in `owners`; scans the key every 0.25 s (at once on an
inotify open) and, when an outside program takes the key (`Look.taken()`: lock or open, still there
at the next scan), stops the ssh and its helpers, writes `auth-turn: cancelled: security key taken
by <name>` on the ssh's own stderr (opened through `/proc/<ssh>/fd/2` for that one write), and
notifies. A blocking connect pauses the grace (and idle) timer like an open prompt, within the cap,
so a slow tailnet wake-up does not release the turn before the key is used (review m4; a
`ProxyCommand`'s connect is not seen, as before).

The wrong-PIN check (controller ruling 4; plan review F3, system m9): as soon as a prompt follows the
first helper (the PIN), the watchdog writes `checking: true` **while the ssh still runs**, so the
entry outlives the ssh for every reader. When the turn ends — the ssh ended, or it moved on to
another key or a password — the watchdog reads the tries again inside the turn; `wrong_pin_check`
stops if the entry is gone (it never reads the key outside the turn). For the same plug-in as the
gate's reading, a drop is reported (`Wrong PIN for your security key: 7 tries left`, plus the
replug reminder after three wrong PINs in a row).

**Files:**
- Modify: `lib/watchdog.py`
- Test (modify): `tests/test_watchdog.py`

**Interfaces:**
- Consumes: `keyuse.look/Debounce/Look.taken`, `keys.single_device_reading/check_replug/watch_paths`, `notices.taken_summary/wrong_pin_summary/REPLUG`, `events.event`, `TurnList.update(add_owner=, checking=)`, `keywatch.KeyWatch`.
- Produces: `watchdog.Action = Literal["wait", "release", "kill", "taken"]`; `Observation(..., connecting: bool = False)`; `WatchState.asked_after_helper: bool`; `watchdog.tell(ssh_pid, text)`; `watchdog.wrong_pin_check(tl, seq, label, requester)`; `watchdog.run(tl, seq, ssh_pid, ssh_start, t, clock=..., sleep=time.sleep, taken: Callable[[], list[KeyBusy]] | None = None) -> Action`.

- [ ] **Step 1: Write the failing tests**

Modify `tests/test_watchdog.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/tests/test_watchdog.py b/tests/test_watchdog.py
index 894a216..052b8b6 100644
--- a/tests/test_watchdog.py
+++ b/tests/test_watchdog.py
@@ -11,6 +11,7 @@ import time
 from pathlib import Path
 from typing import TYPE_CHECKING
 
+import keys
 import procs
 import pytest
 import turns
@@ -18,6 +19,8 @@ import watchdog
 from watchdog import Observation, Timings, WatchState, decide
 
 if TYPE_CHECKING:
+    from collections.abc import Iterator
+
     from conftest import FakeSystem
 
 T = Timings(grace=10, idle=2, cap=600, kill_cap=180, poll=0.1)
@@ -177,13 +180,18 @@ def _tcp(fake: FakeSystem, st: str, inode: int) -> None:
     (net / "tcp6").write_text("header\n")
 
 
-def test_connect_in_wait_woken_is_not_a_prompt(fake: FakeSystem) -> None:
+def test_a_connect_is_not_a_prompt_but_pauses_the_grace(fake: FakeSystem) -> None:
     _tcp(fake, "02", 4242)                                               # SYN_SENT
     fake.process(520, "ssh", start_ticks=7, wchan="wait_woken", fds={"3": "socket:[4242]"})
-    assert watchdog.observe(procs.scan(), 520, 7) == Observation(True, (), False)
+    assert watchdog.observe(procs.scan(), 520, 7) == Observation(True, (), False, connecting=True)
     s = WatchState(started=0)
-    action, at = drive(s, [(30, obs())])
-    assert (action, at) == ("release", pytest.approx(10.0))
+    connect = Observation(ssh_alive=True, helpers=(), prompt_open=False, connecting=True)
+    action, _ = drive(s, [(2, obs()), (40, connect)])                    # a slow tailnet wake-up
+    assert action == "wait"
+    action, at = drive(s, [(100, obs())])
+    assert (action, at) == ("release", pytest.approx(48.0))             # 2 s before, 8 s after
+    action, at = drive(WatchState(started=0), [(700, connect)], step=1)
+    assert (action, at) == ("release", pytest.approx(600.0))            # within the cap
 
 
 def test_terminal_read_with_an_established_socket_is_a_prompt(fake: FakeSystem) -> None:
@@ -246,3 +254,185 @@ def test_a_signalled_watchdog_removes_the_entry(monkeypatch: pytest.MonkeyPatch,
             if p is not None and p.poll() is None:
                 p.kill()
                 p.wait()
+
+
+def test_a_prompt_after_the_first_helper_is_a_pin() -> None:
+    s = WatchState(started=0)
+    drive(s, [(1, obs(prompt=True))])                                    # a host-key question
+    assert not s.asked_after_helper
+    drive(s, [(2, obs(helper=True)), (5, obs(prompt=True))])             # helper #1, then the PIN
+    assert s.asked_after_helper
+
+
+def test_tell_writes_to_the_ssh_terminal_only(fake: FakeSystem, tmp_path: Path) -> None:
+    tty = tmp_path / "tty"
+    tty.write_text("")
+    fake.process(700, "ssh", fds={"2": tty})
+    watchdog.tell(700, "auth-turn: cancelled: security key taken by Brave")
+    watchdog.tell(701, "nobody")                                         # gone: nothing, no error
+    assert tty.read_text() == "auth-turn: cancelled: security key taken by Brave\n"
+
+
+def test_run_records_itself_and_scans_the_key(monkeypatch: pytest.MonkeyPatch) -> None:
+    tl = turns.TurnList()
+    entry = tl.register("ssh", os.getpid(), "root@h", "test")
+    me = procs.stat(os.getpid())
+    assert me is not None
+    seen: list[list[list[int]]] = []
+
+    def taken() -> list[turns.KeyBusy]:
+        e = tl.get(entry["seq"])
+        assert e is not None
+        assert e["kind"] == "ssh"
+        seen.append(e.get("owners", []))
+        return []
+
+    t = Timings(grace=0.3, idle=2, cap=600, kill_cap=180, poll=0.05)
+    assert watchdog.run(tl, entry["seq"], os.getpid(), me.start, t, taken=taken) == "release"
+    assert seen
+    assert seen[0] == [[os.getpid(), me.start]]
+    assert tl.live() == []
+
+
+@pytest.mark.xdist_group("timing")
+def test_run_stops_the_login_when_another_program_takes_the_key(tmp_path: Path) -> None:
+    bindir = tmp_path / "bin"
+    bindir.mkdir()
+    shutil.copy("/usr/bin/bash", bindir / "ssh")
+    ssh = subprocess.Popen([str(bindir / "ssh"), "-c", "sleep 60"], stderr=subprocess.PIPE)
+    try:
+        me = procs.stat(ssh.pid)
+        assert me is not None
+        tl = turns.TurnList()
+        entry = tl.register("ssh", ssh.pid, "root@h", "test (pid 1)")
+        t = Timings(grace=30, idle=2, cap=600, kill_cap=180, poll=0.05)
+
+        def brave() -> list[turns.KeyBusy]:
+            return [turns.KeyBusy("Brave", "Brave (brave, pid 4120)", browser=True)]
+
+        assert watchdog.run(tl, entry["seq"], ssh.pid, me.start, t, taken=brave) == "taken"
+        assert ssh.wait(timeout=5) != 0
+        assert ssh.stderr is not None
+        assert b"auth-turn: cancelled: security key taken by Brave" in ssh.stderr.read()
+        assert tl.live() == []
+        logged = json.loads((tmp_path / "state/events.log").read_text().splitlines()[-1])
+        assert (logged["kind"], logged["action"]) == ("ssh-taken", "SSH login to root@h")
+    finally:
+        if ssh.poll() is None:
+            os.kill(ssh.pid, 9)
+
+
+def test_wrong_pin_check_inside_the_turn(fake: FakeSystem, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
+    sent = tmp_path / "notify.log"
+    (tmp_path / "notify").write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" >> {sent}\n')
+    (tmp_path / "notify").chmod(0o755)
+    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(tmp_path / "notify"))
+    fake.process(902, "ssh", start_ticks=777)
+    fake.process(os.getpid(), "auth-turn", start_ticks=800)              # the watchdog
+    tl = turns.TurnList()
+    entry = tl.register("ssh", 902, "root@h", "claude (pid 1)")
+    tl.update(entry["seq"], state="active", pin_retries=8, pin_plug="boot:1:7", add_owner=(os.getpid(), 800))
+    (fake.proc / "902" / "stat").unlink()                                # the ssh ended after the PIN
+    retries = [7]
+    plugs = ["boot:1:7"]
+
+    def reading() -> keys.Reading:
+        e = tl.get(entry["seq"])
+        assert e is not None
+        assert e.get("checking") is True
+        assert [x["seq"] for x in tl.live()] == [entry["seq"]]          # the turn is still held
+        return keys.Reading("/dev/hidraw2", retries[0], "/sys/usb1/1-4", plugs[0])
+
+    monkeypatch.setattr(keys, "single_device_reading", reading)
+    watchdog.wrong_pin_check(tl, entry["seq"], "root@h", "claude (pid 1)")
+    deadline = time.monotonic() + 5
+    while not sent.exists() and time.monotonic() < deadline:            # the notifier runs detached
+        time.sleep(0.02)
+    assert "Wrong PIN for your security key: 7 tries left" in sent.read_text()
+    logged = json.loads((tmp_path / "state/events.log").read_text().splitlines()[-1])
+    assert (logged["kind"], logged["action"]) == ("ssh-wrong-pin", "SSH login to root@h")
+    sent.unlink()
+    retries[0], plugs[0] = 6, "boot:1:9"                                 # another key, or replugged
+    watchdog.wrong_pin_check(tl, entry["seq"], "root@h", "claude (pid 1)")
+    retries[0], plugs[0] = 8, "boot:1:7"                                 # no drop
+    watchdog.wrong_pin_check(tl, entry["seq"], "root@h", "claude (pid 1)")
+    time.sleep(0.3)
+    assert not sent.exists()
+    assert len((tmp_path / "state/events.log").read_text().splitlines()) == 1
+
+
+def test_run_checks_the_pin_only_after_a_pin_was_asked(monkeypatch: pytest.MonkeyPatch) -> None:
+    tl = turns.TurnList()
+    entry = tl.register("ssh", os.getpid(), "root@h", "test")
+    checked: list[int] = []
+    for phases, expected in (([obs(helper=True), obs(prompt=True), obs(alive=False)], [entry["seq"]]),
+                             ([obs(prompt=True), obs(helper=True), obs(alive=False)], [])):
+        checked.clear()
+        script = iter(phases)
+
+        def observe(table: procs.Table, pid: int, start: int, script: Iterator[Observation] = script) -> Observation:
+            return next(script)
+
+        def check(tl_: turns.TurnList, seq: int, label: str, requester: str) -> None:
+            checked.append(seq)
+
+        def none() -> list[turns.KeyBusy]:
+            return []
+
+        def no_sleep(_: float) -> None:
+            pass
+
+        monkeypatch.setattr(watchdog, "observe", observe)
+        monkeypatch.setattr(watchdog, "wrong_pin_check", check)
+        e = tl.register("ssh", os.getpid(), "root@h", "test") if not expected else entry
+        assert watchdog.run(tl, e["seq"], os.getpid(), 1, T, sleep=no_sleep, taken=none) == "release"
+        assert checked == expected
+
+
+def test_checking_is_set_while_the_ssh_still_runs_so_readers_keep_the_entry(fake: FakeSystem,
+                                                                          monkeypatch: pytest.MonkeyPatch) -> None:
+    """Plan review F3: between the ssh's end and the check, another reader must not prune the entry."""
+    fake.process(902, "ssh", start_ticks=777)
+    fake.process(os.getpid(), "auth-turn", start_ticks=800)
+    tl = turns.TurnList()
+    entry = tl.register("ssh", 902, "root@h", "claude (pid 1)")
+    tl.update(entry["seq"], state="active", pin_retries=8, pin_plug="boot:1:7")
+    seen: list[bool] = []
+    script = iter([obs(helper=True), obs(prompt=True), obs(alive=False)])
+
+    def observe(table: procs.Table, pid: int, start: int) -> Observation:
+        o = next(script)
+        if not o.ssh_alive:
+            (fake.proc / "902" / "stat").unlink()               # the ssh is gone ...
+            seen.append(any(e["seq"] == entry["seq"] for e in tl.live()))   # ... a gate reads the list
+        return o
+
+    def reading() -> keys.Reading:
+        return keys.Reading("/dev/hidraw2", 8, "/sys/usb1/1-4", "boot:1:7")
+
+    def none() -> list[turns.KeyBusy]:
+        return []
+
+    def no_sleep(_: float) -> None:
+        pass
+
+    monkeypatch.setattr(watchdog, "observe", observe)
+    monkeypatch.setattr(keys, "single_device_reading", reading)
+    assert watchdog.run(tl, entry["seq"], 902, 777, T, sleep=no_sleep, taken=none) == "release"
+    assert seen == [True]                                        # it survived that read
+
+
+def test_wrong_pin_check_never_reads_without_the_entry(monkeypatch: pytest.MonkeyPatch) -> None:
+    tl = turns.TurnList()
+    entry = tl.register("ssh", os.getpid(), "root@h", "x")
+    tl.update(entry["seq"], pin_retries=8, pin_plug="p")
+    tl.remove(entry["seq"])
+    reads: list[int] = []
+
+    def reading() -> keys.Reading:
+        reads.append(1)
+        return keys.Reading("/dev/hidraw2", 7, "/sys/usb1/1-4", "p")
+
+    monkeypatch.setattr(keys, "single_device_reading", reading)
+    watchdog.wrong_pin_check(tl, entry["seq"], "root@h", "x")
+    assert reads == []
```

- [ ] **Step 2: Run them to see them fail**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_watchdog.py
```

Expected: FAIL — 9 failed: `TypeError: Observation.__init__() got an unexpected keyword argument 'connecting'`, `AttributeError: module 'watchdog' has no attribute 'tell'` / `wrong_pin_check`, `TypeError: run() got an unexpected keyword argument 'taken'`.

- [ ] **Step 3: Implement**

Modify `lib/watchdog.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/lib/watchdog.py b/lib/watchdog.py
index 0504471..0311be4 100644
--- a/lib/watchdog.py
+++ b/lib/watchdog.py
@@ -7,9 +7,22 @@ reads its terminal (wchan n_tty_read or wait_woken), or has a child that is neit
 ssh-sk-helper (the askpass) while blocked reading a pipe from it (anon_pipe_read; a ProxyCommand
 child leaves ssh in poll, so it is not a prompt). Every ssh below it counts too: a ProxyJump's
 inner `ssh -W` asks the jump host's PIN itself. A login that never uses the key is released
-after `grace` seconds of no prompt. Timers stop while a prompt is open, except the absolute `cap`.
-A helper still running `kill_cap` seconds of key time after the first one appeared is an
-untouched key or a stuck server: the helpers and ssh are killed and the user is told.
+after `grace` seconds of no prompt. Timers stop while a prompt is open or ssh is still in a
+blocking connect (a slow tailnet wake-up), except the absolute `cap`. A helper still running
+`kill_cap` seconds of key time after the first one appeared is an untouched key or a stuck
+server: the helpers and ssh are killed and the user is told.
+
+C2, during the turn:
+- the watchdog records itself in the entry's `owners`, so its own fido2-token read is ours;
+- an outside program that holds the key's lock or has it open (keyuse, debounced: it must still
+  be there at the next scan) while our ssh holds the turn stops the ssh and its helpers; the
+  terminal says `auth-turn: cancelled: security key taken by <name>` and a notification names it.
+  An inotify open on a FIDO node scans at once;
+- once a prompt follows its first helper (the PIN), the entry gets `checking` at once, while the
+  ssh still runs, so it outlives the ssh for every reader; when the turn ends (the ssh ended, or
+  moved on), the watchdog reads the tries again (fido2-token -I); only for the same plug-in as the
+  gate's reading, a drop is reported with the tries left (and the replug reminder after three
+  wrong PINs in a row). Then the turn is released.
 """
 
 from __future__ import annotations
@@ -22,16 +35,20 @@ from dataclasses import dataclass
 from typing import TYPE_CHECKING, Literal
 
 import events
+import keys
+import keyuse
+import notices
 import procs
 import settings
+from keywatch import KeyWatch
 
 if TYPE_CHECKING:
     from collections.abc import Callable
     from types import FrameType
 
-    from turns import TurnList
+    from turns import KeyBusy, TurnList
 
-type Action = Literal["wait", "release", "kill"]
+type Action = Literal["wait", "release", "kill", "taken"]
 # What signal.signal returns and accepts back.
 type _Handler = Callable[[int, FrameType | None], object] | int | signal.Handlers | None
 SK_HELPER = "ssh-sk-helper"
@@ -62,6 +79,7 @@ class Observation:
     ssh_alive: bool
     helpers: tuple[int, ...]
     prompt_open: bool
+    connecting: bool = False
 
 
 @dataclass
@@ -72,6 +90,7 @@ class WatchState:
     idle_run: float = 0.0
     key_time: float = 0.0
     helper_seen: bool = False
+    asked_after_helper: bool = False   # a prompt after the first helper: a PIN
 
 
 def decide(state: WatchState, obs: Observation, now: float, t: Timings) -> Action:
@@ -86,8 +105,10 @@ def decide(state: WatchState, obs: Observation, now: float, t: Timings) -> Actio
         state.idle_run = 0.0
         if state.key_time >= t.kill_cap:
             return "kill"
-    elif obs.prompt_open:
-        state.idle_run = 0.0          # a question pauses every timer but the cap
+    elif obs.prompt_open or obs.connecting:
+        state.idle_run = 0.0          # a question (or a slow connect) pauses every timer but the cap
+        if obs.prompt_open and state.helper_seen:
+            state.asked_after_helper = True
     elif state.helper_seen:
         state.key_time += dt
         state.idle_run += dt
@@ -133,7 +154,9 @@ def observe(table: procs.Table, ssh_pid: int, ssh_start: int) -> Observation:
         return Observation(ssh_alive=False, helpers=(), prompt_open=False)
     helpers = tuple(sorted(pid for pid in table.descendants(ssh_pid)
                            if (q := table.live(pid)) is not None and q.comm == SK_HELPER))
-    return Observation(ssh_alive=True, helpers=helpers, prompt_open=prompt_open(table, ssh_pid))
+    asks = prompt_open(table, ssh_pid)
+    connecting = not helpers and not asks and procs.connecting(ssh_pid)
+    return Observation(ssh_alive=True, helpers=helpers, prompt_open=asks, connecting=connecting)
 
 
 def _kill(table: procs.Table, pids: list[int], sleep: Callable[[float], None]) -> None:
@@ -146,6 +169,37 @@ def _kill(table: procs.Table, pids: list[int], sleep: Callable[[float], None]) -
         sleep(1.0)
 
 
+def tell(ssh_pid: int, text: str) -> None:
+    """One line on the ssh's own stderr (its terminal), opened through /proc only for this write,
+    so the detached watchdog never holds the terminal or a pipe open."""
+    with contextlib.suppress(OSError):
+        fd = os.open(f"{procs.PROC}/{ssh_pid}/fd/2", os.O_WRONLY | os.O_NONBLOCK | os.O_NOCTTY | os.O_APPEND)
+        try:
+            os.write(fd, (text + "\n").encode())
+        finally:
+            os.close(fd)
+
+
+def wrong_pin_check(tl: TurnList, seq: int, label: str, requester: str) -> None:
+    """Inside the turn: read the tries again after a PIN; report a drop for the same plug-in."""
+    entry = tl.get(seq)
+    if entry is None or entry["kind"] != "ssh" or "pin_retries" not in entry or "pin_plug" not in entry:
+        return
+    if not tl.update(seq, checking=True):
+        return                                  # the entry is gone: no read outside the turn
+    reading = keys.single_device_reading()
+    if reading is None or reading.plug != entry["pin_plug"]:
+        return
+    if reading.retries < entry["pin_retries"]:
+        replug = keys.check_replug(reading)
+        events.event("ssh-wrong-pin", notices.wrong_pin_summary(reading.retries), f"SSH login to {label}",
+                     requester, detail=notices.REPLUG if replug else "")
+
+
+def _key_taken(tl: TurnList, debounce: keyuse.Debounce) -> list[KeyBusy]:
+    return keyuse.look(tl.entries(), os.getuid(), debounce=debounce).taken()
+
+
 def _exit_on_signals() -> dict[signal.Signals, _Handler]:
     """SIGTERM and SIGHUP raise SystemExit, so run()'s finally removes the entry."""
 
@@ -161,27 +215,65 @@ def _exit_on_signals() -> dict[signal.Signals, _Handler]:
 
 def run(tl: TurnList, seq: int, ssh_pid: int, ssh_start: int, t: Timings,
         clock: Callable[[], float] = time.monotonic,
-        sleep: Callable[[float], None] = time.sleep) -> Action:
-    """Watch until release or kill; the entry is removed however this ends (SIGTERM, SIGHUP too)."""
+        sleep: Callable[[float], None] = time.sleep,
+        taken: Callable[[], list[KeyBusy]] | None = None) -> Action:
+    """Watch until release or kill; the entry is removed however this ends (SIGTERM, SIGHUP too).
+
+    `taken` (tests) stands in for the key scan: outside programs that took the key."""
     previous = _exit_on_signals()
+    watch = KeyWatch()
     try:
+        me = procs.stat(os.getpid())
+        if me is not None:
+            tl.update(seq, add_owner=(me.pid, me.start))
         entry = next((e for e in tl.snapshot() if e["seq"] == seq), None)
         label = entry["label"] if entry else "ssh"
         requester = entry["requester"] if entry else "unknown"
         state = WatchState(started=clock())
+        debounce = keyuse.Debounce()
+        scan_taken = taken or (lambda: _key_taken(tl, debounce))
+        key_every = settings.seconds("key_scan")
+        last_scan = float("-inf")
+        woke = False
+        checking = False
         while True:
             table = procs.scan()
             obs = observe(table, ssh_pid, ssh_start)
             action = decide(state, obs, clock(), t)
+            if state.asked_after_helper and not checking:
+                # The PIN was asked: from now the entry outlives the ssh (with this watchdog in its
+                # owners), so the check after it ends still holds the turn whoever reads the list.
+                checking = tl.update(seq, checking=True)
             if action == "wait":
-                sleep(t.poll)
+                now = clock()
+                if woke or now - last_scan >= key_every:
+                    last_scan = now
+                    takers = scan_taken()
+                    if takers:
+                        name = takers[0].name
+                        tell(ssh_pid, f"auth-turn: cancelled: security key taken by {name}")
+                        _kill(table, [*obs.helpers, ssh_pid], sleep)
+                        if entry is not None:
+                            events.event("ssh-taken", notices.taken_summary(entry, name),
+                                         f"SSH login to {label}", requester)
+                        return "taken"
+                if sleep is time.sleep:
+                    watch.ensure(keys.watch_paths())
+                    woke = watch.wait(t.poll)
+                else:
+                    sleep(t.poll)
                 continue
             if action == "kill":
                 _kill(table, [*obs.helpers, ssh_pid], sleep)
                 events.event("ssh-hard-cap", "SSH login stopped", f"SSH {label}", requester,
                              detail=f"The security key was in use for more than {int(t.kill_cap)} s.")
+            elif state.asked_after_helper:
+                # The ssh ended after the PIN, or the turn ends with it still alive (it moved on to
+                # another key or a password): read the tries now, inside the turn.
+                wrong_pin_check(tl, seq, label, requester)
             return action
     finally:
+        watch.close()
         with contextlib.suppress(Exception):
             tl.remove(seq)
         for sig, handler in previous.items():
```

- [ ] **Step 4: Run the tests and the gate**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_watchdog.py
make gate
make test
```

Expected: `make gate` clean; `make test`: `479 passed`, `181 model tests pass`, `77 askpass model tests pass`, `all passed`.

- [ ] **Step 5: Commit**

```bash
git add lib/watchdog.py tests/test_watchdog.py
git commit -q -m "C2 task 13: watchdog: owners, mid-request cancel, connect pauses the grace, wrong PIN in the turn

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

---

### Task 14: `pkexec-queued` and `auth-turn wait`/`list`: the polkit rule, the terminal line, places and externals

`auth-turn wait` (what `pkexec-queued` runs) now uses the shared rule with the key scan: a `pkexec`
entry never takes its turn while a polkit request is live, nor while an outside program holds or
opens the key; the line is `pkexec-queued: waiting: security key in use by Brave (Ctrl-C to
cancel)` (C1's line when an entry is ahead); after 1.5 s the critical notification (Resolved 11);
a click cancels with exit 130, which `pkexec-queued` passes on without running `pkexec`.
`auth-turn list` prints the spec's view: outside key users first (`  key    Brave (brave, pid 4120)
— has the key open, not queued`), then the entries by place (`1 ssh    active   SSH login to
ntw@office-tower-omarchy — claude (pid 4711) in foot`); `--json` adds `externals`. C1's
`busy.for_ssh`/`for_pkexec` go: nothing uses them any more. The wait sweeps toasts left by dead waiters first (`notices.sweep`). Exit 130 is documented in the
repo (Task 19), and Task 19 proposes the one-line addition to the user's global
`~/.claude/CLAUDE.md` for the user to approve (the plan never edits that file).

**Files:**
- Modify: `bin/pkexec-queued`
- Modify: `lib/auth_turn_cli.py`
- Modify: `lib/busy.py`
- Test (modify): `tests/test-pkexec-queued.sh`
- Test (modify): `tests/test_busy_events.py`
- Test (modify): `tests/test_cli.py`

**Interfaces:**
- Consumes: `turns.ready/wait_turn/place_key`, `keyuse.look`, `notices.pkexec_line/action/WaitingNotice/...`, `gate.ENTRY`, `TurnList.request_cancel`.
- Produces: `auth_turn_cli._wait(tl, seq, timeout) -> int` (0 turn, 1 gone, 75 timeout, 130 cancelled); `auth_turn_cli.list_turns(tl, *, as_json: bool) -> int`; `USE_TEXT`; `auth-turn list --json` = `{"entries": [...by place...], "externals": [External.as_json()...], "polkit_busy": bool}`; `bin/pkexec-queued` exit 130 on a cancelled wait; `busy` keeps `counts`, `polkit_helpers`, `sk_helpers`.

- [ ] **Step 1: Write the failing tests**

Modify `tests/test-pkexec-queued.sh` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/tests/test-pkexec-queued.sh b/tests/test-pkexec-queued.sh
index 73febc0..7b217c8 100755
--- a/tests/test-pkexec-queued.sh
+++ b/tests/test-pkexec-queued.sh
@@ -79,6 +79,33 @@ wait $holder; wait $p
 grep -q "^start after-ssh" "$tmp/log"; check "pkexec runs after the ssh turn" "$?" 0
 grep -q "root@h" "$tmp/err6"; check "waiting line names the ssh login" "$?" 0
 
+# 6b. A live polkit request (a D-Bus client's, say) makes pkexec-queued wait, whatever its ticket:
+#     Quickshell runs one flow at a time.
+: > "$tmp/log"
+sleep 2 & companion=$!
+/usr/bin/python3 -I -c 'import sys; sys.path[:0] = [sys.argv[1] + "/lib", sys.argv[1] + "/polkit-dialog"]
+import turns; turns.TurnList().register_polkit(int(sys.argv[2]), "Authentication is needed to mount", "", agent=(1, 1), token="auth-1", limit=60)' "$here" $companion
+"$tool" after-polkit 2>"$tmp/err6b" & p=$!
+sleep 0.7
+grep -q "^start after-polkit" "$tmp/log"; check "pkexec waits while a polkit request is live" "$?" 1
+wait $companion; wait $p
+grep -q "^start after-polkit" "$tmp/log"; check "pkexec runs once the polkit request is over" "$?" 0
+grep -q "Authentication is needed to mount" "$tmp/err6b"; check "waiting line names the polkit request" "$?" 0
+
+# 6c. A click on the waiting notification (auth-turn cancel) ends the wait: 130, no pkexec.
+: > "$tmp/log"
+sleep 3 & holder=$!
+"$at" register --kind ssh --pid $holder --label "root@h" >/dev/null
+"$tool" clicked 2>/dev/null & p=$!
+sleep 0.7
+seq=$("$at" list --json | /usr/bin/python3 -c 'import json,sys; print([e for e in json.load(sys.stdin)["entries"] if e["kind"] == "pkexec"][0]["seq"])')
+start=$("$at" list --json | /usr/bin/python3 -c 'import json,sys; print([e for e in json.load(sys.stdin)["entries"] if e["kind"] == "pkexec"][0]["pid_start"])')
+"$at" cancel --seq "$seq" --start "$start" >/dev/null
+wait $p; rc=$?
+check "a cancelled wait exits 130" "$rc" 130
+grep -q "^start clicked" "$tmp/log"; check "a cancelled wait never runs pkexec" "$?" 1
+kill $holder 2>/dev/null; wait $holder 2>/dev/null
+
 # 7. auth-turn missing: the plain flock still serialises.
 : > "$tmp/log"
 mkdir "$tmp/solo"; cp "$tool" "$tmp/solo/pkexec-queued"
```

Modify `tests/test_busy_events.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/tests/test_busy_events.py b/tests/test_busy_events.py
index 34c502c..1da4d7c 100644
--- a/tests/test_busy_events.py
+++ b/tests/test_busy_events.py
@@ -39,16 +39,14 @@ def test_sk_helpers_exclude_own_tree_and_other_users(fake: FakeSystem, tmp_path:
     fake.process(81, "ssh-sk-helper", uid=1000, env=env, ppid=79)
     fake.process(82, "ssh-sk-helper", uid=1001, env=env)
     assert [p.pid for p in busy.sk_helpers(procs.scan(), 1000, {81})] == [80]
-    assert busy.for_pkexec(1000)
-    assert busy.for_ssh(1000, 79)                # 80 is someone else's key use
     fake.process(80, "ssh-sk-helper", uid=1000, env=env, state="Z")
-    assert not busy.for_ssh(1000, 79)            # only its own helper (81) is left
+    assert [p.pid for p in busy.sk_helpers(procs.scan(), 1000, {81})] == []
 
 
 def test_outside_test_mode_every_helper_counts(fake: FakeSystem, monkeypatch: pytest.MonkeyPatch) -> None:
     monkeypatch.delenv("OMARCHY_AUTH_PROMPTS_TEST")
     fake.process(90, "ssh-sk-helper", uid=1000)
-    assert busy.for_pkexec(1000)
+    assert [p.pid for p in busy.sk_helpers(procs.scan(), 1000, set())] == [90]
 
 
 def make_notifier(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
```

Replace `tests/test_cli.py` with (most of it changes; the whole file is clearer than a diff):

```python
"""auth-turn CLI: register, mark, wait, release, list, self-test (run as a program, in test mode)."""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from typing import TYPE_CHECKING

import turns

if TYPE_CHECKING:
    import pytest

BIN = Path(__file__).resolve().parent.parent / "bin" / "auth-turn"


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(BIN), *args], capture_output=True, text=True, check=False, timeout=30)


def test_register_list_mark_wait_release(tmp_path: Path) -> None:
    seq = run("register", "--kind", "pkexec", "--pid", str(os.getpid()), "--label", "pkexec true").stdout.strip()
    assert seq.isdigit()
    assert (tmp_path / "rt/turns" / f"{seq}.json").exists()       # the test runtime, not /run/user
    listed = json.loads(run("list", "--json").stdout)
    assert [e["seq"] for e in listed["entries"]] == [int(seq)]
    assert (listed["polkit_busy"], listed["externals"]) == (False, [])
    assert run("mark", seq, "--state", "active").returncode == 0
    assert run("wait", seq, "--timeout", "1").returncode == 0
    assert run("release", seq).returncode == 0
    assert json.loads(run("list", "--json").stdout)["entries"] == []
    assert run("wait", seq, "--timeout", "1").returncode == 1       # gone


def test_wait_times_out_behind_another(tmp_path: Path) -> None:
    pid = str(os.getpid())
    run("register", "--kind", "ssh", "--pid", pid, "--label", "root@h")
    seq = run("register", "--kind", "pkexec", "--pid", pid, "--label", "pkexec true").stdout.strip()
    done = run("wait", seq, "--timeout", "0.3")
    assert done.returncode == 75
    assert "waiting for another authentication to finish: root@h" in done.stderr
    logged = json.loads((tmp_path / "state/events.log").read_text().splitlines()[-1])
    assert logged["kind"] == "pkexec-turn-timeout"


def test_version_self_test_and_usage() -> None:
    assert run("--version").stdout == "dev\n"
    done = run("self-test")
    assert (done.returncode, done.stdout) == (0, "ok\n")
    assert run().returncode == 2
    assert run("frobnicate").returncode == 2


def test_ssh_gate_outside_ssh_exits_one_at_once() -> None:
    done = run("ssh-gate", "a@b", "b", "22")
    assert (done.returncode, done.stdout, done.stderr) == (1, "", "")


def test_list_by_place_with_polkit_entries(tmp_path: Path) -> None:
    tl = turns.TurnList()
    s = tl.register("ssh", os.getpid(), "ntw@office-tower-omarchy", "claude (pid 4711) in foot")
    tl.update(s["seq"], state="active")
    tl.register_polkit(os.getpid(), "Authorize running '/usr/bin/true'", "", agent=(1, 1), token="auth-1", limit=60)
    out = run("list").stdout.splitlines()
    assert out == ["1 ssh    active   SSH login to ntw@office-tower-omarchy — claude (pid 4711) in foot",
                   "2 polkit waiting  Authorize running '/usr/bin/true'"]


def test_wait_names_the_polkit_request_it_waits_for(tmp_path: Path) -> None:
    tl = turns.TurnList()
    tl.register_polkit(os.getpid(), "Authorize running '/usr/bin/true'", "", agent=(1, 1), token="auth-1", limit=60)
    seq = run("register", "--kind", "pkexec", "--pid", str(os.getpid()), "--label", "pkexec x").stdout.strip()
    done = run("wait", seq, "--timeout", "0.3")
    assert done.returncode == 75
    assert "waiting for another authentication to finish: Authorize running '/usr/bin/true'" in done.stderr


def test_wait_notifies_and_a_click_cancels(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sent = tmp_path / "notify.log"
    (tmp_path / "notify").write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" >> {sent}\necho 12\n')
    (tmp_path / "notify").chmod(0o755)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(tmp_path / "notify"))
    monkeypatch.setenv("OMARCHY_AUTH_TURN_NOTICE_GRACE", "0.1")
    tl = turns.TurnList()
    tl.register("ssh", os.getpid(), "root@h", "claude (pid 1)")
    seq = run("register", "--kind", "pkexec", "--pid", str(os.getpid()), "--label", "pkexec x").stdout.strip()
    waiter = subprocess.Popen([str(BIN), "wait", seq, "--timeout", "30"], stderr=subprocess.PIPE, text=True)
    deadline = time.monotonic() + 10
    while not sent.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    args = sent.read_text().splitlines()
    assert args[:5] == ["--app-name", "omarchy-action", "-p", "-u", "critical"]
    assert args[5].startswith("Authorization waiting · 2nd in line · auth-")
    start = args[args.index("--start") + 1]
    assert run("cancel", "--seq", seq, "--start", start).returncode == 0
    assert waiter.wait(timeout=10) == 130
    assert waiter.stderr is not None
    assert "pkexec-queued: cancelled" in waiter.stderr.read()
```

- [ ] **Step 2: Run them to see them fail**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_cli.py tests/test_busy_events.py
OMARCHY_AUTH_PROMPTS_TEST=1 tests/test-pkexec-queued.sh
```

Expected: FAIL — 3 failed: `KeyError: 'externals'`, the list format test, `test_wait_notifies_and_a_click_cancels` (no notification from C1's wait); the shell test fails `a cancelled wait exits 130` (C1's wait times out with 75).

- [ ] **Step 3: Implement**

Modify `bin/pkexec-queued` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/bin/pkexec-queued b/bin/pkexec-queued
index b6681d5..fd1f869 100755
--- a/bin/pkexec-queued
+++ b/bin/pkexec-queued
@@ -16,6 +16,11 @@
 # anything; 75 means a real timeout only. If auth-turn is missing or fails in any other way, the
 # plain lock alone serialises callers, as before the turn list existed.
 #
+# C2: the wait also holds back while a polkit request is live (Quickshell runs one flow at a time)
+# and while another program has the security key; the waiting line says which
+# ("pkexec-queued: waiting: security key in use by Brave (Ctrl-C to cancel)"), a notification
+# says the same after 1.5 s, and a click on it cancels (exit 130, pkexec never runs).
+#
 # Test mode (lib/settings.py): OMARCHY_AUTH_PROMPTS_TEST=1 with OMARCHY_AUTH_PROMPTS_RUNTIME
 # outside /run/user/ moves the runtime dir there and runs $PKEXEC (a stub) instead of pkexec.
 set -u
@@ -48,6 +53,7 @@ if [[ -n $seq ]]; then
     0) ;;
     75) echo "pkexec-queued: gave up after ${wait_s}s waiting for the authentication queue" >&2
         exit 75 ;;
+    130) exit 130 ;;   # cancelled from the waiting notification: pkexec never runs
     *) "$at" release "$seq" 2>/dev/null; seq="" ;;   # auth-turn broken: the plain lock below
   esac
 fi
```

Modify `lib/auth_turn_cli.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/lib/auth_turn_cli.py b/lib/auth_turn_cli.py
index f910fad..3727f7c 100644
--- a/lib/auth_turn_cli.py
+++ b/lib/auth_turn_cli.py
@@ -1,10 +1,10 @@
 """auth-turn: the turn list's command line.
 
   register --kind {ssh,pkexec} --pid N --label L   print the new entry's seq
-  wait SEQ [--timeout S]     0 when it is SEQ's turn, 75 on timeout, 1 if the entry is gone
+  wait SEQ [--timeout S]     0 when it is SEQ's turn, 75 on timeout, 130 if cancelled, 1 if gone
   mark SEQ --state S         waiting | active | locked
   release SEQ
-  list [--json]              entries in order (and whether a polkit helper is live)
+  list [--json]              entries by place, and the programs outside the list using the key
   cancel --seq N --start S   a waiting notification's click: cancel N if it still waits
   polkit-session             the polkit card's companion for one request (stdin/stdout protocol)
   ssh-gate LABEL HOST PORT   the Match exec gate (always exits 1)
@@ -21,17 +21,17 @@ import sys
 import tempfile
 from pathlib import Path
 
-import busy
 import events
+import keyuse
+import notices
 import polkit_session
-import procs
 import settings
 import watchdog
-from gate import ssh_gate
+from gate import ENTRY, ssh_gate
 from requester import describe
-from turns import AnyEntry, KeyBusy, TurnList, Verdict, ready, wait_turn
+from turns import AnyEntry, TurnList, Verdict, places, ready, wait_turn
 
-KEY_LOGIN = KeyBusy("a security-key login", "a security-key login")
+USE_TEXT = {"lock": "holds the key", "open": "has the key open, not queued", "waiting": "waiting for the key"}
 
 
 def _parser() -> argparse.ArgumentParser:
@@ -84,25 +84,45 @@ def self_test() -> int:
 
 
 def _wait(tl: TurnList, seq: int, timeout: float) -> int:
+    """pkexec-queued's turn: never while a polkit request is live (Quickshell runs one flow at a
+    time), never while an outside program has the key. The terminal says why; after
+    `notice_grace` a critical notification does too (pkexec-queued may run without a terminal),
+    and a click on it cancels: 130, and pkexec never runs."""
     uid = os.getuid()
+    notices.sweep()
+    entry = tl.get(seq)
+    token = notices.new_token()
+    tl.update(seq, token=token)
+    click = [str(ENTRY), "cancel", "--seq", str(seq), "--start", str(entry["pid_start"] if entry else 0)]
+    notice = notices.WaitingNotice(token, click)
 
     def verdict(me: AnyEntry, live: list[AnyEntry]) -> Verdict:
-        return ready(me, live, helpers=[KEY_LOGIN] if busy.for_pkexec(uid) else [])
+        look = keyuse.look(tl.entries(), uid)
+        return ready(me, live, busy=look.busy(), helpers=look.unlisted)
 
-    announced: list[str] = []
+    said: list[str] = []
 
     def announce(v: Verdict, waited: float) -> None:
-        if announced:
-            return
-        what = v.ahead["label"] if v.ahead else (v.busy.long_name if v.busy else KEY_LOGIN.long_name)
-        announced.append(what)
-        print(f"pkexec-queued: waiting for another authentication to finish: {what}", file=sys.stderr)
+        line = notices.pkexec_line(v)
+        if not said or said[-1] != line:
+            said.append(line)
+            print(line, file=sys.stderr)
+        current = tl.get(seq)
+        if current is not None:
+            notice.update(waited, notices.waiting_summary(current, v.place), notices.waiting_body(current, v))
 
-    outcome = wait_turn(tl, seq, timeout=timeout, verdict=verdict, on_wait=announce)
+    try:
+        outcome = wait_turn(tl, seq, timeout=timeout, verdict=verdict, on_wait=announce)
+    finally:
+        notice.close()
     if outcome == "turn":
         return 0
     if outcome == "gone":
         return 1
+    if outcome == "cancelled":
+        tl.remove(seq)
+        print("pkexec-queued: cancelled", file=sys.stderr)
+        return 130
     entry = next((e for e in tl.snapshot() if e["seq"] == seq), None)
     tl.remove(seq)
     if entry is not None:
@@ -111,6 +131,26 @@ def _wait(tl: TurnList, seq: int, timeout: float) -> int:
     return 75
 
 
+def list_turns(tl: TurnList, *, as_json: bool) -> int:
+    """The queue by place, and the programs outside it that use the key (computed now, never stored)."""
+    live = tl.snapshot()
+    key = places(live)
+    entries = sorted(live, key=lambda e: key[e["seq"]])
+    look = keyuse.look(tl.entries(), os.getuid())
+    if as_json:
+        print(json.dumps({"entries": entries, "externals": [e.as_json() for e in look.externals],
+                          "polkit_busy": bool(look.unlisted)}))
+        return 0
+    for e in look.externals:
+        print(f"  key    {e.long_name} — {USE_TEXT[e.use]}")
+    for place, e in enumerate(entries, 1):
+        who = f" — {e['requester']}" if e["requester"] else ""
+        print(f"{place} {e['kind']:<6} {e['state']:<8} {notices.action(e)}{who}")
+    for b in look.unlisted:
+        print(f"  key    {b.long_name} — not queued (its card has no companion)")
+    return 0
+
+
 def main(argv: list[str]) -> int:
     args = _parser().parse_args(argv)
     if args.version:
@@ -145,13 +185,6 @@ def main(argv: list[str]) -> int:
         print("auth-turn: nothing to cancel (it has its turn, or has ended)", file=sys.stderr)
         return 1
     if cmd == "list":
-        entries = tl.snapshot()
-        if args.json:
-            print(json.dumps({"entries": entries,
-                              "polkit_busy": bool(busy.polkit_helpers(procs.scan(), os.getuid()))}))
-        else:
-            for e in entries:
-                print(f"{e['seq']} {e['kind']} {e['state']} {e['label']} ({e['requester']})")
-        return 0
+        return list_turns(tl, as_json=args.json)
     action = watchdog.run(tl, args.seq, args.pid, args.start, watchdog.Timings.current())
     return 0 if action == "release" else 1
```

Modify `lib/busy.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/lib/busy.py b/lib/busy.py
index f9f1280..f60ac5e 100644
--- a/lib/busy.py
+++ b/lib/busy.py
@@ -1,10 +1,10 @@
-"""Implicit turns: authentication work already on the key that has no turn entry.
+"""This user's polkit helpers and ssh-sk-helpers, and which processes count in test mode.
 
 A live polkit helper of this user (its unit instance name ends in -<uid>.service) is a polkit
-request in progress, or an orphan of a cancelled one still holding the key. A live ssh-sk-helper
-of this user outside the caller's own ssh is key use by another ssh (or an orphan of a killed one).
-In test mode only the test's own processes count (same runtime override in their environment), so
-tests neither wait for the real desktop nor depend on it.
+request in progress, or an orphan of a cancelled one. keyuse decides which of them hold anyone
+back (C2: only those no polkit entry lists). In test mode only the test's own processes count
+(same runtime override in their environment), so tests neither wait for the real desktop nor
+depend on it.
 """
 
 from __future__ import annotations
@@ -40,13 +40,3 @@ def sk_helpers(table: procs.Table, uid: int, exclude: set[int]) -> list[procs.Pr
     return [p for p in table.procs.values()
             if p.comm == SK_HELPER_COMM and p.state != "Z" and p.pid not in exclude
             and procs.uid(p.pid) == uid and counts(p.pid)]
-
-
-def for_ssh(uid: int, ssh_pid: int) -> bool:
-    """Something else is on the key: a polkit helper, or an ssh-sk-helper outside this ssh."""
-    table = procs.scan()
-    return bool(polkit_helpers(table, uid)) or bool(sk_helpers(table, uid, table.descendants(ssh_pid)))
-
-
-def for_pkexec(uid: int) -> bool:
-    return bool(sk_helpers(procs.scan(), uid, set()))
```

- [ ] **Step 4: Run the tests and the gate**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_busy_events.py tests/test_cli.py
make gate
make test
```

Expected: `make gate` clean; `make test`: `482 passed`, `181 model tests pass`, `77 askpass model tests pass`, `all passed`. The shell test prints `ok` for cases 6b and 6c.

- [ ] **Step 5: Commit**

```bash
git add bin/pkexec-queued lib/auth_turn_cli.py lib/busy.py tests/test-pkexec-queued.sh tests/test_busy_events.py tests/test_cli.py
git commit -q -m "C2 task 14: pkexec-queued waits for live polkit requests and the key, notifies, 130 on a click; list shows externals

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

---

### Task 15: `install.py install --system` (and `--dry-run`, `--check`, `--trial`), `uninstall --system`

One `pkexec-queued` runs the release's `lib/system_apply.py` as root (never a working tree's file):
the waiter files root-owned under `/usr/local/lib/omarchy-auth-prompts/` (`bin/auth-turn-pam`,
`lib/pam_waiter.py`, `lib/fido_locks.py`, and — new in v2 — `lib/pam_edit.py` and
`lib/system_apply.py` themselves, byte-compiled), then our line directly above `pam_u2f` after
re-checking the preconditions as root, a backup, a check of the new text before writing it and a
check of the written file (put the backup back if wrong).

v2 (controller rulings 1, 7, 8, 10; reviews F11, F13, F15, F-1, F-11):

- **Ways back without polkit:** `install.py rollback` (user side only, back to the previous release:
  the C1 card has no companion, so the waiter finds no entry and runs `pam_u2f` after 2 s), and,
  only when polkit itself is broken, one line the user types:
  `sudo /usr/bin/python3 -I /usr/local/lib/omarchy-auth-prompts/lib/system_apply.py uninstall`
  (it runs the root-owned copy). Both are tested; the dry run prints them. `uninstall --system` runs
  the root-owned copy too (else the active release's; never a working tree's).
- Every PAM write: temp file, fsync, rename, fsync of the directory; backups under
  `/var/lib/omarchy-auth-prompts/backups/` (not `/etc/pam.d`, where any file is a PAM service); a
  failed post-condition restores the same way; a missing `polkit-1` changes nothing.
- Preconditions, as the user: the active release has the companion and the waiter; the helper
  socket is active and the helper not setuid; **the helper's sandbox lets the waiter see the list**
  (pam-u2f's drop-in); Quickshell is the patched build **and every running Quickshell is that
  build**; the PAM file passes `install_problems`; no `auth-turn` gate, watchdog or wait runs. The
  user-side `install` refuses while those run too.
- `--check` also reports directory modes, stray files under the target, the sandbox, a talking
  module before the key, and a running Quickshell that is not the patched build; a re-run of
  `omarchy-setup-security-fido2` (our line no longer right above `pam_u2f`) says to uninstall and
  install again.
- `--trial` installs the files and the throwaway service `/etc/pam.d/auth-turn-trial` for Task 17;
  `uninstall --system --trial` removes it (and the files, unless `polkit-1` uses them).

Tests run the root step through a `pkexec-queued` stub under a fake root (`--root`, refused when
run as root), with a stub `systemctl` and a running fake `quickshell` (a copy of `sleep`). A test runs the installed copy with `--help` (no root), as Task 18 does on the machine.

**Files:**
- Modify: `install.py`
- Create: `lib/system_apply.py`
- Test (create): `tests/test_install_system.py`

**Interfaces:**
- Consumes: `pam_edit`, `system_checks` (`helper_sandbox_problems`, `quickshell_agents`, `agent_problem`, …), `settings.tool("pkexec-queued"|"systemctl")`, `settings.file("system-root"|"pam-polkit"|...)`, `busy.counts`, `procs`, `install.Layout/load_manifest/rollback`; tests use `conftest.systemctl_stub`.
- Produces: `lib/system_apply.py` (`TARGET`, `PAM`, `TRIAL`, `BACKUPS`, `FILES`, `install_files(release, root, as_root)`, `write_synced(path, text, like=None, mode=0o644)`, `edit_pam(root, change, problems, out) -> bool`, `main(argv) -> int` with actions `install --release DIR`, `uninstall`, `trial --release DIR`, `trial-remove`, `--root DIR` for tests); `install.py`: `SYSTEM_TARGET`, `SYSTEM_FILES`, `EMERGENCY`, `auth_turn_processes() -> list[str]`, `refuse_while_auth_turn_runs()`, `active_release(lay) -> Path | None`, `agent_problems() -> list[str]`, `system_problems(lay) -> list[str]`, `system_trial(*, home=None, out=print)`, `system_install(*, home=None, dry_run=False, out=print)`, `system_uninstall(*, home=None, trial=False, out=print)`, `system_check(*, home=None, out=print) -> int`; CLI `install --system [--dry-run | --check | --trial]`, `uninstall --system [--trial]`; `bin/auth-turn-pam` in `RELEASE_FILES`.

- [ ] **Step 1: Write the failing tests**

Create `tests/test_install_system.py`:

```python
"""install.py --system in a fake root: preconditions, dry run, the root step, check, uninstall.

The root step runs through a pkexec-queued stub that just runs the command (as the user), with
`--root` pointing /etc and /usr/local into the test's directory. Nothing touches the real PAM file.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
import time
from typing import TYPE_CHECKING

import pam_edit
import pytest
import system_apply
from conftest import systemctl_stub
from pam_waiter import WAITER_LINE

import install

if TYPE_CHECKING:
    from collections.abc import Generator, Iterator
    from pathlib import Path

TOWER = ("auth      sufficient pam_u2f.so cue authfile=/etc/fido2/fido2\nauth      required pam_unix.so\n\n"
         "account   required pam_unix.so\npassword  required pam_unix.so\nsession   required pam_unix.so\n")


class Out:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def __call__(self, line: str) -> None:
        self.lines.append(line)

    def text(self) -> str:
        return "\n".join(self.lines)


class Sys:
    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.tmp: Path = tmp_path
        self.monkeypatch: pytest.MonkeyPatch = monkeypatch
        self.root: Path = tmp_path / "sysroot"
        self.pam: Path = self.root / "etc/pam.d/polkit-1"
        self.pam.parent.mkdir(parents=True)
        self.pam.write_text(TOWER)
        self.pacman: Path = tmp_path / "pacman"
        self.quickshell("0.3.1-1.1")
        self.helper: Path = tmp_path / "polkit-agent-helper-1"
        self.helper.write_text("")
        self.helper.chmod(0o755)
        systemctl_stub(tmp_path, monkeypatch)
        self.pkexec_log: Path = tmp_path / "pkexec-queued.log"
        pq = tmp_path / "pkexec-queued"
        pq.write_text(f'#!/bin/sh\necho "$*" >> {self.pkexec_log}\nexec "$@"\n')
        pq.chmod(0o755)
        for var, value in (("OMARCHY_AUTH_PROMPTS_PAM_FILE", self.pam), ("OMARCHY_AUTH_PROMPTS_SYSTEM_ROOT", self.root),
                           ("OMARCHY_AUTH_PROMPTS_PACMAN_LOCAL", self.pacman),
                           ("OMARCHY_AUTH_PROMPTS_POLKIT_HELPER", self.helper),
                           ("OMARCHY_AUTH_PROMPTS_PKEXEC_QUEUED", pq)):
            monkeypatch.setenv(var, str(value))
        self.home: Path = tmp_path / "home"
        # A running "quickshell" of this test (a copy of sleep under that name): the polkit agent.
        agent = tmp_path / "bin/quickshell"
        agent.parent.mkdir()
        shutil.copy("/usr/bin/sleep", agent)
        self.agent: subprocess.Popen[bytes] = subprocess.Popen([str(agent), "60"])

    def quickshell(self, version: str, installed: int = 1_000) -> None:
        for d in self.pacman.glob("quickshell-*"):
            for f in d.iterdir():
                f.unlink()
            d.rmdir()
        (self.pacman / f"quickshell-{version}").mkdir(parents=True)
        (self.pacman / f"quickshell-{version}" / "desc").write_text(f"%NAME%\nquickshell\n\n%INSTALLDATE%\n{installed}\n")

    @property
    def target(self) -> Path:
        return self.root / "usr/local/lib/omarchy-auth-prompts"


@pytest.fixture
def system(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Sys]:
    s = Sys(tmp_path, monkeypatch)
    try:
        yield s
    finally:
        s.agent.kill()
        s.agent.wait()


@pytest.fixture
def user_side(system: Sys) -> Sys:
    install.install("t1", home=system.home, out=Out())
    return system


def test_refuses_without_the_user_side(system: Sys) -> None:
    with pytest.raises(install.InstallError, match="install the user side first"):
        install.system_install(home=system.home, out=Out())


@pytest.mark.parametrize(("damage", "message"), [
    ("quickshell", "is not the patched build"),
    ("old-shell", "started before the patched build was installed"),
    ("sandbox", "polkit helper unit: ProtectHome=yes"),
    ("setuid", "the polkit helper is setuid"),
    ("socket", "polkit-agent-helper.socket is not active"),
    ("two-u2f", "expected exactly one pam_u2f auth line, found 2"),
    ("no-cue", "has no `cue`"),
])
def test_preconditions(user_side: Sys, damage: str, message: str) -> None:
    if damage == "quickshell":
        user_side.quickshell("0.3.2-1")
    elif damage == "old-shell":
        user_side.quickshell("0.3.1-1.1", installed=int(time.time()) + 3600)   # installed after the shell started
    elif damage == "sandbox":
        systemctl_stub(user_side.tmp, user_side.monkeypatch, protect_home="yes")
    elif damage == "setuid":
        user_side.helper.chmod(0o4755)
    elif damage == "socket":
        systemctl_stub(user_side.tmp, user_side.monkeypatch, active=False)
    elif damage == "two-u2f":
        user_side.pam.write_text("auth sufficient pam_u2f.so cue\n" + TOWER)
    else:
        user_side.pam.write_text(TOWER.replace(" cue", ""))
    with pytest.raises(install.InstallError, match=message):
        install.system_install(home=user_side.home, out=Out())
    assert not user_side.target.exists()


@contextlib.contextmanager
def c1_wait(tmp_path: Path) -> Generator[None]:
    """A running `auth-turn wait` (a C1 one would ignore polkit entries)."""
    fake = tmp_path / "old/bin/auth-turn"
    fake.parent.mkdir(parents=True)
    fake.write_text("#!/bin/sh\nsleep 30\n")
    fake.chmod(0o755)
    child = subprocess.Popen([str(fake), "wait", "5"])
    try:
        yield
    finally:
        child.kill()
        child.wait()


def test_refuses_while_an_auth_turn_wait_runs(user_side: Sys) -> None:
    with c1_wait(user_side.tmp), pytest.raises(install.InstallError, match="finish these first"):
        install.system_install(home=user_side.home, out=Out())


def test_the_user_side_install_refuses_too(system: Sys) -> None:
    """Plan review F-11: v2 entries start with the user side, so it checks as well."""
    with c1_wait(system.tmp), pytest.raises(install.InstallError, match="finish these first"):
        install.install("t1", home=system.home, out=Out())


def test_dry_run_changes_nothing(user_side: Sys) -> None:
    out = Out()
    install.system_install(home=user_side.home, dry_run=True, out=out)
    assert f"  +{WAITER_LINE}" in out.lines
    assert user_side.pam.read_text() == TOWER
    assert not user_side.target.exists()


def test_install_check_reinstall_and_uninstall(user_side: Sys) -> None:
    out = Out()
    install.system_install(home=user_side.home, out=out)
    text = user_side.pam.read_text()
    assert text == pam_edit.insert(TOWER)
    assert sorted(p.name for p in user_side.pam.parent.iterdir()) == ["polkit-1"]   # no backup in pam.d
    assert list((user_side.root / "var/lib/omarchy-auth-prompts/backups").glob("polkit-1.*"))
    waiter = user_side.target / "bin/auth-turn-pam"
    assert oct(waiter.stat().st_mode & 0o777) == "0o755"
    assert oct((user_side.target / "lib/pam_waiter.py").stat().st_mode & 0o777) == "0o644"
    assert (user_side.target / "lib/fido_locks.py").is_file()
    assert "ok   /etc/pam.d/polkit-1: our line is directly above pam_u2f (with cue)" in out.lines
    install.system_install(home=user_side.home, out=Out())       # again: one line, not two
    assert user_side.pam.read_text().count(WAITER_LINE) == 1
    omarchy = "auth      sufficient pam_fprintd.so\n" + user_side.pam.read_text()   # a later Omarchy edit
    user_side.pam.write_text(omarchy)
    install.system_uninstall(home=user_side.home, out=Out())
    assert user_side.pam.read_text() == "auth      sufficient pam_fprintd.so\n" + TOWER
    assert not user_side.target.exists()


def test_the_installed_waiter_runs_and_falls_back_outside_a_helper(user_side: Sys) -> None:
    install.system_install(home=user_side.home, out=Out())
    done = subprocess.run([str(user_side.target / "bin/auth-turn-pam")], capture_output=True, timeout=10,
                          check=False, env={"PATH": "/usr/bin"})
    assert done.returncode == 1


def test_check_reports_drift(user_side: Sys) -> None:
    install.system_install(home=user_side.home, out=Out())
    assert install.system_check(home=user_side.home, out=Out()) == 0
    (user_side.target / "lib/pam_waiter.py").write_text("# edited\n")
    out = Out()
    assert install.system_check(home=user_side.home, out=out) == 1
    assert "differs from the active release" in out.text()
    user_side.pam.write_text(user_side.pam.read_text().replace(
        "auth      sufficient pam_u2f.so cue authfile=/etc/fido2/fido2\n", ""))   # omarchy-remove-security-fido2
    user_side.quickshell("0.3.2-1")
    out = Out()
    install.system_check(home=user_side.home, out=out)
    assert "FAIL /etc/pam.d/polkit-1" in out.text()
    assert "warn Quickshell 0.3.2-1 is not the patched build" in out.text()


def test_the_root_step_rechecks_the_pam_file(user_side: Sys) -> None:
    release = install.active_release(install.Layout(user_side.home))
    assert release is not None
    user_side.pam.write_text("auth required pam_unix.so\n")      # changed since the dry run
    assert system_apply.main(["install", "--release", str(release), "--root", str(user_side.root)]) == 1
    assert not user_side.target.exists()


def test_edit_pam_refuses_bad_text_and_undoes_a_bad_write(tmp_path: Path) -> None:
    pam = tmp_path / "etc/pam.d/polkit-1"
    pam.parent.mkdir(parents=True)
    pam.write_text(TOWER)
    out = Out()
    assert not system_apply.edit_pam(tmp_path, lambda text: "", pam_edit.after_install_problems, out)
    assert pam.read_text() == TOWER                              # refused before writing
    calls: list[str] = []

    def fails_after_writing(text: str) -> list[str]:
        calls.append(text)
        return [] if len(calls) == 1 else ["simulated"]

    assert not system_apply.edit_pam(tmp_path, pam_edit.insert, fails_after_writing, out)
    assert pam.read_text() == TOWER                              # the backup is back
    assert "put the backup back" in out.text()


def test_root_option_is_for_tests_only(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert system_apply.main(["uninstall", "--root", str(tmp_path)]) == 2


def test_trial_service_then_removal(user_side: Sys) -> None:
    install.system_trial(home=user_side.home, out=Out())
    trial = user_side.root / "etc/pam.d/auth-turn-trial"
    assert trial.read_text() == pam_edit.insert(TOWER)
    assert user_side.pam.read_text() == TOWER                    # the real file is untouched
    assert (user_side.target / "bin/auth-turn-pam").is_file()
    install.system_uninstall(home=user_side.home, trial=True, out=Out())
    assert not trial.exists()
    assert not user_side.target.exists()                         # polkit-1 does not use them


def test_trial_removal_keeps_files_polkit_uses(user_side: Sys) -> None:
    install.system_install(home=user_side.home, out=Out())
    install.system_trial(home=user_side.home, out=Out())
    install.system_uninstall(home=user_side.home, trial=True, out=Out())
    assert (user_side.target / "bin/auth-turn-pam").is_file()
    assert WAITER_LINE in user_side.pam.read_text()


def test_the_way_back_without_polkit_is_a_rollback(user_side: Sys) -> None:
    """Controller ruling 1: `install.py rollback` needs no polkit prompt; the waiter then finds no
    companion and runs pam_u2f (tests/test_pam_waiter.py::test_not_listed_falls_back_after_the_claim_wait)."""
    install.install("t2", home=user_side.home, out=Out())
    install.system_install(home=user_side.home, out=Out())
    calls = user_side.pkexec_log.read_text()
    install.rollback(home=user_side.home, out=Out())
    assert install.load_manifest(install.Layout(user_side.home)) is not None
    assert (install.Layout(user_side.home).current.read_text().strip()) == "t1"
    assert user_side.pkexec_log.read_text() == calls             # no root step, no polkit card


def test_the_emergency_line_uninstalls_from_the_root_owned_copy(user_side: Sys) -> None:
    """Controller ruling 1: when polkit itself is broken the user types one sudo line; it runs the
    root-owned copy installed with the waiter (here without sudo, under the test root)."""
    install.system_install(home=user_side.home, out=Out())
    copy = user_side.target / "lib/system_apply.py"
    assert install.EMERGENCY == "sudo /usr/bin/python3 -I /usr/local/lib/omarchy-auth-prompts/lib/system_apply.py uninstall"
    done = subprocess.run(["/usr/bin/python3", "-I", str(copy), "uninstall", "--root", str(user_side.root)],
                          capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 0, done.stderr
    assert user_side.pam.read_text() == TOWER
    assert not user_side.target.exists()


def test_uninstall_runs_the_root_owned_copy_not_a_working_tree(user_side: Sys) -> None:
    install.system_install(home=user_side.home, out=Out())
    install.system_uninstall(home=user_side.home, out=Out())
    assert f"{user_side.target}/lib/system_apply.py uninstall" in user_side.pkexec_log.read_text().splitlines()[-1]


def test_check_reports_stray_files_and_open_directories(user_side: Sys) -> None:
    install.system_install(home=user_side.home, out=Out())
    (user_side.target / "polkit-dialog").mkdir()
    (user_side.target / "polkit-dialog/fido_locks.py").write_text("# planted\n")
    (user_side.target / "lib").chmod(0o777)
    out = Out()
    assert install.system_check(home=user_side.home, out=out) == 1
    assert "polkit-dialog/fido_locks.py: not installed by install.py --system" in out.text()
    assert f"FAIL {user_side.target}/lib: not root-owned or writable by others" in out.text()
    (user_side.target / "lib").chmod(0o755)


def test_a_missing_pam_file_changes_nothing(user_side: Sys) -> None:
    user_side.pam.unlink()
    assert system_apply.main(["uninstall", "--root", str(user_side.root)]) == 1


def test_sudo_is_never_touched(user_side: Sys) -> None:
    sudo = user_side.root / "etc/pam.d/sudo"
    sudo.write_text("auth sufficient pam_u2f.so cue\nauth include system-auth\n")
    before = sudo.read_bytes(), sudo.stat().st_mtime_ns
    install.system_install(home=user_side.home, out=Out())
    install.system_uninstall(home=user_side.home, out=Out())
    assert (sudo.read_bytes(), sudo.stat().st_mtime_ns) == before


def test_the_root_owned_copy_answers_help_without_root(user_side: Sys) -> None:
    """Rereview 3: Task 18 checks the real copy the same way (stat, then `--help`, no root needed)."""
    install.system_install(home=user_side.home, out=Out())
    done = subprocess.run(["/usr/bin/python3", "-I", str(user_side.target / "lib/system_apply.py"), "--help"],
                          capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 0, done.stderr
    assert "install,uninstall,trial,trial-remove" in done.stdout
```

- [ ] **Step 2: Run them to see them fail**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_install_system.py
```

Expected: FAIL — `ModuleNotFoundError: No module named 'system_apply'`.

- [ ] **Step 3: Implement**

Modify `install.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/install.py b/install.py
index c7cb0f9..fd751fc 100755
--- a/install.py
+++ b/install.py
@@ -3,7 +3,9 @@
 
   install.py install [--allow-dirty] [--session-env] [--ssh-config] [--compare-yk-has-cred]
                      [--no-restart]
+  install.py install --system [--dry-run | --check | --trial]
   install.py uninstall [--ssh-config] [--no-restart]
+  install.py uninstall --system [--trial]
   install.py rollback [--no-restart]
   install.py status
 
@@ -23,6 +25,17 @@ The shell is restarted only when no authentication prompt is live.
 
 The release holds a copy of this file and ~/.local/bin/omarchy-auth-prompts runs it, so status,
 uninstall and rollback work without the checkout; `install` runs only from a checkout.
+
+`--system` (C2) installs the root PAM waiter from the active release, through one pkexec-queued:
+root-owned files under /usr/local/lib/omarchy-auth-prompts/ and one line directly above pam_u2f
+in /etc/pam.d/polkit-1. It refuses unless the polkit helper is socket-activated and not setuid,
+Quickshell is the locally patched build, the PAM file has exactly one pam_u2f line (with `cue`)
+and a pam_unix line and our line is absent or exactly ours, the active release has the companion,
+and no auth-turn gate, watchdog or wait (a C1 process, which ignores polkit entries) is running.
+`--dry-run` shows the change and stops; `--check` reports drift. `uninstall --system` removes our
+line (not a backup restore) and the root files. `--trial` installs the files and a throwaway PAM
+service, /etc/pam.d/auth-turn-trial (polkit-1 with our line), for the pamtester check before the
+real file changes; `uninstall --system --trial` removes it again.
 """
 
 from __future__ import annotations
@@ -30,6 +43,7 @@ from __future__ import annotations
 import argparse
 import contextlib
 import datetime
+import difflib
 import hashlib
 import json
 import os
@@ -49,8 +63,10 @@ sys.path[:0] = [str(REPO / "lib"), str(REPO / "polkit-dialog")]
 
 import askpass  # noqa: E402
 import busy  # noqa: E402
+import pam_edit  # noqa: E402
 import procs  # noqa: E402
 import settings  # noqa: E402
+import system_checks  # noqa: E402
 from turns import TurnList  # noqa: E402
 
 if TYPE_CHECKING:
@@ -72,6 +88,7 @@ RELEASE_FILES: list[str] = [
     "bin/yk-has-cred",
     "bin/auth-turn",
     "bin/omarchy-ssh-askpass",
+    "bin/auth-turn-pam",
     "ssh/omarchy-auth-prompts.conf.in",
     "ssh-askpass/yk-ssh",
     "ssh-askpass/plugin/shell.qml",
@@ -714,6 +731,7 @@ def install(version: str, *, home: Path | None = None, source: Path = REPO,
     check_safe_paths(lay)
     if not _VERSION_OK.match(version):
         raise InstallError(f"bad version {version!r}")
+    refuse_while_auth_turn_runs()
     inst = Installer(lay, load_manifest(lay) or new_manifest(), out)
     inst.note_new_dirs([lay.releases, lay.bin, lay.plugins,
                         *(lay.home / t for t in HOME_TEMPLATES),
@@ -837,6 +855,200 @@ def status(*, home: Path | None = None) -> dict[str, object]:
             "ssh_config": rec["path"] if rec else None}
 
 
+# ---- C2: the root PAM waiter (--system) ------------------------------------------------------
+
+SYSTEM_TARGET = "usr/local/lib/omarchy-auth-prompts"
+# installed path under SYSTEM_TARGET -> release path (system_apply.FILES says the same)
+SYSTEM_FILES = {"bin/auth-turn-pam": "bin/auth-turn-pam", "lib/pam_waiter.py": "lib/pam_waiter.py",
+                "lib/fido_locks.py": "polkit-dialog/fido_locks.py", "lib/pam_edit.py": "lib/pam_edit.py",
+                "lib/system_apply.py": "lib/system_apply.py"}
+EMERGENCY = f"sudo /usr/bin/python3 -I /{SYSTEM_TARGET}/lib/system_apply.py uninstall"
+C1_SUBCOMMANDS = frozenset({"ssh-gate", "watchdog", "wait"})
+
+
+def auth_turn_processes() -> list[str]:
+    """Running auth-turn gates, watchdogs and waits: a C1 one ignores polkit entries, and any of
+    them may hold an entry across the change (in test mode only the test's own processes count)."""
+    found: list[str] = []
+    for p in procs.scan().procs.values():
+        argv = procs.cmdline(p.pid)
+        at = next((i for i, a in enumerate(argv[:3]) if a.endswith("/auth-turn")), None)
+        if at is None or p.state == "Z" or not busy.counts(p.pid):
+            continue
+        if at + 1 < len(argv) and argv[at + 1] in C1_SUBCOMMANDS:
+            found.append(f"auth-turn {argv[at + 1]} (pid {p.pid})")
+    return found
+
+
+def refuse_while_auth_turn_runs() -> None:
+    running = auth_turn_processes()
+    if running:
+        raise InstallError(f"finish these first (an older auth-turn ignores polkit requests): {', '.join(running)}")
+
+
+def active_release(lay: Layout) -> Path | None:
+    m = load_manifest(lay)
+    if m is None or not m["current"]:
+        return None
+    release = lay.releases / m["current"]
+    return release if release.is_dir() else None
+
+
+def agent_problems() -> list[str]:
+    agents = system_checks.quickshell_agents()
+    if not agents:
+        return ["no running Quickshell (the polkit agent) found"]
+    return [f"Quickshell pid {a}: {why}" for a in agents if (why := system_checks.agent_problem(a))]
+
+
+def system_problems(lay: Layout) -> list[str]:
+    found: list[str] = []
+    release = active_release(lay)
+    if release is None or not (release / "lib/polkit_session.py").is_file() \
+            or not (release / "bin/auth-turn-pam").is_file():
+        found.append("install the user side first (install.py install), then restart the shell")
+    if not system_checks.helper_socket_active():
+        found.append("polkit-agent-helper.socket is not active: polkit runs its helper setuid here")
+    if system_checks.helper_setuid() is not False:
+        found.append("the polkit helper is setuid (or missing): the waiter needs the socket-activated helper")
+    found += system_checks.helper_sandbox_problems()
+    if not system_checks.quickshell_patched():
+        found.append(f"Quickshell {system_checks.quickshell_version() or '?'} is not the patched build "
+                     f"({', '.join(sorted(system_checks.PATCHED_QUICKSHELL))})")
+    else:
+        found += agent_problems()
+    found += [f"/etc/pam.d/polkit-1: {p}" for p in pam_edit.install_problems(pam_edit.analyse(system_checks.pam_text()))]
+    running = auth_turn_processes()
+    if running:
+        found.append(f"finish these first (an older auth-turn ignores polkit requests): {', '.join(running)}")
+    return found
+
+
+def _root_step(applier: Path, args: list[str], out: Callable[[str], None]) -> None:
+    """Run `applier` (a release's or the root-owned system_apply.py) as root, one pkexec-queued."""
+    tool = settings.tool("pkexec-queued")
+    if tool is None:
+        raise InstallError("test mode needs a pkexec-queued stub")
+    root = settings.file("system-root")
+    extra = [] if root == Path("/") else ["--root", str(root)]
+    out(f"A polkit card for pkexec appears now ({PYTHON} -I {applier} {' '.join(args)}): approve it "
+        "to change /etc/pam.d/polkit-1.")
+    done = subprocess.run([tool, PYTHON, "-I", str(applier), *args, *extra], check=False)
+    if done.returncode != 0:
+        raise InstallError(f"the root step failed (exit {done.returncode}); see its lines above")
+
+
+def system_trial(*, home: Path | None = None, out: Callable[[str], None] = print) -> None:
+    lay = Layout(home or Path.home())
+    found = system_problems(lay)
+    if found:
+        raise InstallError("--trial refused:\n  " + "\n  ".join(found))
+    release = active_release(lay)
+    assert release is not None
+    _root_step(release / "lib/system_apply.py", ["trial", "--release", str(release)], out)
+
+
+def system_install(*, home: Path | None = None, dry_run: bool = False,
+                   out: Callable[[str], None] = print) -> None:
+    lay = Layout(home or Path.home())
+    found = system_problems(lay)
+    if found:
+        raise InstallError("--system refused:\n  " + "\n  ".join(found))
+    release = active_release(lay)
+    assert release is not None
+    text = system_checks.pam_text()
+    diff = difflib.unified_diff(text.splitlines(keepends=True), pam_edit.insert(text).splitlines(keepends=True),
+                                "/etc/pam.d/polkit-1", "/etc/pam.d/polkit-1 (new)")
+    out("Dry run: /etc/pam.d/polkit-1 would change like this:")
+    for line in diff:
+        out("  " + line.rstrip("\n"))
+    out(f"and {', '.join(SYSTEM_FILES)} would be installed root-owned under /{SYSTEM_TARGET}/ "
+        f"from {release}.")
+    out(f"Ways back: `install.py rollback` (no polkit needed: the waiter then finds no companion and "
+        f"runs pam_u2f after 2 s), `install.py uninstall --system`, and if polkit itself fails: {EMERGENCY}")
+    if dry_run:
+        return
+    _root_step(release / "lib/system_apply.py", ["install", "--release", str(release)], out)
+    if system_check(home=home, out=out) != 0:
+        raise InstallError("installed, but the check found problems (above)")
+
+
+def system_uninstall(*, home: Path | None = None, trial: bool = False,
+                     out: Callable[[str], None] = print) -> None:
+    """Prefer the root-owned copy installed with the waiter; else the active release's. Never a
+    working tree's file."""
+    installed = settings.file("system-root") / SYSTEM_TARGET / "lib/system_apply.py"
+    release = active_release(Layout(home or Path.home()))
+    if installed.is_file():
+        applier = Path("/") / SYSTEM_TARGET / "lib/system_apply.py" if settings.file("system-root") == Path("/") else installed
+    elif release is not None and (release / "lib/system_apply.py").is_file():
+        applier = release / "lib/system_apply.py"
+    else:
+        raise InstallError("no installed system_apply.py (nothing installed?); the release is gone too")
+    _root_step(applier, ["trial-remove" if trial else "uninstall"], out)
+
+
+def system_check(*, home: Path | None = None, out: Callable[[str], None] = print) -> int:
+    """Report drift: the waiter files and directories against the active release, the helper's
+    sandbox, the PAM line, the installed and the running Quickshell."""
+    lay = Layout(home or Path.home())
+    bad = 0
+    root = settings.file("system-root")
+    target = root / SYSTEM_TARGET
+    release = active_release(lay)
+    expected = {target / rel for rel in SYSTEM_FILES} | {target / "VERSION"}
+    for d in (target, target / "bin", target / "lib"):
+        try:
+            st = d.stat()
+        except OSError:
+            continue
+        if (st.st_uid != 0 and not settings.test_mode()) or st.st_mode & 0o022:
+            out(f"FAIL {d}: not root-owned or writable by others")
+            bad += 1
+    if target.is_dir():
+        for path in sorted(target.rglob("*")):
+            if path.is_file() and path not in expected and "__pycache__" not in path.parts:
+                out(f"FAIL {path}: not installed by install.py --system")
+                bad += 1
+    for rel, src in SYSTEM_FILES.items():
+        path = target / rel
+        try:
+            st = path.stat()
+            same = release is not None and path.read_bytes() == (release / src).read_bytes()
+        except OSError:
+            out(f"FAIL {path}: missing")
+            bad += 1
+            continue
+        owner_ok = st.st_uid == 0 or settings.test_mode()
+        writable = bool(st.st_mode & 0o022)
+        if not same or not owner_ok or writable:
+            out(f"FAIL {path}: {'differs from the active release' if not same else 'not root-owned or writable by others'}")
+            bad += 1
+        else:
+            out(f"ok   {path}")
+    for problem in system_checks.helper_sandbox_problems():
+        out(f"FAIL {problem}")
+        bad += 1
+    state = pam_edit.analyse(system_checks.pam_text())
+    if state.ours == 1 and state.adjacent and state.cue:
+        out("ok   /etc/pam.d/polkit-1: our line is directly above pam_u2f (with cue)")
+    else:
+        out("FAIL /etc/pam.d/polkit-1: our line is missing or not directly above pam_u2f with cue "
+            "(after omarchy-remove-security-fido2, or a new omarchy-setup-security-fido2: run "
+            "install.py uninstall --system, then install --system)")
+        bad += 1
+    if state.talker_first:
+        out("warn /etc/pam.d/polkit-1: pam_fprintd runs before the key: polkit cards never hide")
+    if system_checks.quickshell_patched():
+        out(f"ok   Quickshell {system_checks.quickshell_version()} (patched)")
+        for problem in agent_problems():
+            out(f"warn {problem}: polkit cards do not hide until the shell runs the patched build")
+    else:
+        out(f"warn Quickshell {system_checks.quickshell_version() or '?'} is not the patched build: "
+            "polkit cards no longer hide while they wait")
+    return 1 if bad else 0
+
+
 def main(argv: list[str]) -> int:
     if argv == ["--version"]:
         print(settings.release_version())
@@ -849,15 +1061,30 @@ def main(argv: list[str]) -> int:
     i.add_argument("--ssh-config", action="store_true")
     i.add_argument("--compare-yk-has-cred", action="store_true")
     i.add_argument("--no-restart", action="store_true")
+    i.add_argument("--system", action="store_true", help="the root PAM waiter (through pkexec-queued)")
+    i.add_argument("--dry-run", action="store_true", help="with --system: show the change, change nothing")
+    i.add_argument("--check", action="store_true", help="with --system: report drift, change nothing")
+    i.add_argument("--trial", action="store_true", help="with --system: the pamtester trial service only")
     u = sub.add_parser("uninstall")
     u.add_argument("--ssh-config", action="store_true", help="only take the Include line out")
     u.add_argument("--no-restart", action="store_true")
+    u.add_argument("--system", action="store_true", help="remove our PAM line and the root files")
+    u.add_argument("--trial", action="store_true", help="with --system: remove the trial service only")
     r = sub.add_parser("rollback")
     r.add_argument("--no-restart", action="store_true")
     sub.add_parser("status")
     args = p.parse_args(argv)
     try:
-        if args.cmd == "install":
+        if args.cmd == "install" and args.system:
+            if args.check:
+                return system_check()
+            if args.trial:
+                system_trial()
+            else:
+                system_install(dry_run=args.dry_run)
+        elif args.cmd == "uninstall" and args.system:
+            system_uninstall(trial=args.trial)
+        elif args.cmd == "install":
             if (REPO / "VERSION").exists():
                 raise InstallError("install from a checkout: this copy is an installed release")
             version, dirty = source_version(REPO)
```

Create `lib/system_apply.py`:

```python
#!/usr/bin/python3 -I
"""The root half of `install.py install --system` and `install.py uninstall --system`.

Run through pkexec-queued from the installed release (never from a working tree), or, for
uninstall, from the root-owned copy this script installs next to the waiter:

  system_apply.py install --release DIR   the waiter files, then our line above pam_u2f
  system_apply.py uninstall               our line out of the PAM file, then the waiter files
  system_apply.py trial --release DIR     the waiter files, and /etc/pam.d/auth-turn-trial: a
                                          copy of polkit-1 with our line (the pamtester check,
                                          before the real file changes)
  system_apply.py trial-remove            the trial service, and the files unless polkit-1 uses them

The PAM file is re-checked here, as root, against the same rules install.py checked; it is backed
up under /var/lib/omarchy-auth-prompts/backups/ (not in /etc/pam.d, where every file is a PAM
service), the new text is checked before it is written (the dry run) and the file after (post-
conditions: not empty, pam_unix present, our line directly above pam_u2f, or gone). Every write
goes through a temp file that is fsynced, then renamed, then the directory fsynced: a power loss
never leaves an empty polkit-1 (PAM would fall back to `other`, which denies). A failed
post-condition puts the backup back the same way. Uninstall removes only our line (a backup
restore would undo Omarchy's later edits).

The emergency way out when polkit itself no longer works (the user types it; sudo is untouched):

  sudo /usr/bin/python3 -I /usr/local/lib/omarchy-auth-prompts/lib/system_apply.py uninstall

`--root` (tests only, refused as root) puts /etc, /usr/local and /var/lib under another directory.
"""

from __future__ import annotations

import argparse
import datetime
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "polkit-dialog")]

import pam_edit  # noqa: E402

if TYPE_CHECKING:
    from collections.abc import Callable

TARGET = "usr/local/lib/omarchy-auth-prompts"
PAM = "etc/pam.d/polkit-1"
TRIAL = "etc/pam.d/auth-turn-trial"
BACKUPS = "var/lib/omarchy-auth-prompts/backups"
# installed path -> (release path, mode). system_apply.py and pam_edit.py are there so the way out
# runs a root-owned file.
FILES: dict[str, tuple[str, int]] = {
    "bin/auth-turn-pam": ("bin/auth-turn-pam", 0o755),
    "lib/pam_waiter.py": ("lib/pam_waiter.py", 0o644),
    "lib/fido_locks.py": ("polkit-dialog/fido_locks.py", 0o644),
    "lib/pam_edit.py": ("lib/pam_edit.py", 0o644),
    "lib/system_apply.py": ("lib/system_apply.py", 0o644),
}


def install_files(release: Path, root: Path, as_root: bool) -> None:
    target = root / TARGET
    stage = target.with_name(target.name + ".new")
    shutil.rmtree(stage, ignore_errors=True)
    for rel, (src, mode) in FILES.items():
        dst = stage / rel
        dst.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        dst.write_bytes((release / src).read_bytes())
        dst.chmod(mode)
    (stage / "VERSION").write_text((release / "VERSION").read_text() if (release / "VERSION").exists() else "dev\n")
    subprocess.run(["/usr/bin/python3", "-I", "-m", "compileall", "-q", str(stage)], check=True)
    for path in [stage, *stage.rglob("*")]:
        if as_root:
            os.chown(path, 0, 0, follow_symlinks=False)
        if path.is_dir():
            path.chmod(0o755)
    old = target.with_name(target.name + ".old")
    shutil.rmtree(old, ignore_errors=True)
    if target.exists():
        target.rename(old)
    stage.rename(target)
    shutil.rmtree(old, ignore_errors=True)


def write_synced(path: Path, text: str, like: os.stat_result | None = None, mode: int = 0o644) -> None:
    """Replace `path` with `text`: temp file, fsync, owner and mode (of `like`), rename, fsync dir."""
    tmp = path.with_name(f".{path.name}.new")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, text.encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    tmp.chmod(stat.S_IMODE(like.st_mode) if like is not None else mode)
    if like is not None and os.geteuid() == 0:
        os.chown(tmp, like.st_uid, like.st_gid)
    tmp.replace(path)
    dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def edit_pam(root: Path, change: Callable[[str], str], problems: Callable[[str], list[str]],
             out: Callable[[str], None]) -> bool:
    """Back up, check the new text, write it in place of the old, check again; undo on failure."""
    pam = root / PAM
    try:
        text = pam.read_text()
        st = pam.stat()
    except OSError as e:
        out(f"{pam}: cannot read it ({e}); nothing changed")
        return False
    new = change(text)
    if new == text:
        out(f"{pam}: unchanged")
        return True
    found = problems(new)
    if found:
        out(f"{pam}: refusing, the result would be wrong: {'; '.join(found)}")
        return False
    backups = root / BACKUPS
    backups.mkdir(parents=True, exist_ok=True, mode=0o700)
    backup = backups / f"polkit-1.{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}"
    write_synced(backup, text, mode=0o600)
    write_synced(pam, new, like=st)
    found = problems(pam.read_text())
    if found:
        write_synced(pam, text, like=st)
        out(f"{pam}: put the backup back, the written file was wrong: {'; '.join(found)}")
        return False
    out(f"{pam}: changed (backup {backup})")
    return True


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="system_apply.py")
    p.add_argument("action", choices=["install", "uninstall", "trial", "trial-remove"])
    p.add_argument("--release", type=Path)
    p.add_argument("--root", type=Path, default=Path("/"))
    args = p.parse_args(argv)
    root: Path = args.root
    as_root = os.geteuid() == 0
    if as_root and root != Path("/"):
        print("system_apply.py: --root is for tests only", file=sys.stderr)
        return 2
    try:
        polkit = (root / PAM).read_text()
    except OSError as e:
        print(f"system_apply.py: cannot read {root / PAM} ({e}); nothing changed", file=sys.stderr)
        return 1
    if args.action == "trial-remove":
        (root / TRIAL).unlink(missing_ok=True)
        if not pam_edit.analyse(polkit).ours:
            shutil.rmtree(root / TARGET, ignore_errors=True)
        print(f"{root / TRIAL}: removed")
        return 0
    if args.action in ("install", "trial"):
        release: Path | None = args.release
        if release is None or not (release / "lib/pam_waiter.py").is_file():
            print("system_apply.py: --release must name an installed release", file=sys.stderr)
            return 2
        found = pam_edit.install_problems(pam_edit.analyse(polkit))
        if found:
            print(f"system_apply.py: refusing: {'; '.join(found)}", file=sys.stderr)
            return 1
        install_files(release, root, as_root)
        print(f"{root / TARGET}: installed")
        if args.action == "trial":
            text = pam_edit.insert(polkit)
            found = pam_edit.after_install_problems(text)
            if found:
                print(f"system_apply.py: the trial service would be wrong: {'; '.join(found)}", file=sys.stderr)
                return 1
            write_synced(root / TRIAL, text)
            print(f"{root / TRIAL}: written (a copy of polkit-1 with our line)")
            return 0
        return 0 if edit_pam(root, pam_edit.insert, pam_edit.after_install_problems, print) else 1
    if not edit_pam(root, pam_edit.remove, pam_edit.after_remove_problems, print):
        return 1
    shutil.rmtree(root / TARGET, ignore_errors=True)
    print(f"{root / TARGET}: removed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
```

- [ ] **Step 4: Run the tests and the gate**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_install_system.py
make gate
make test
```

Expected: `make gate` clean; `make test`: `508 passed`, `181 model tests pass`, `77 askpass model tests pass`, `all passed`.

- [ ] **Step 5: Commit**

```bash
git add install.py lib/system_apply.py tests/test_install_system.py
git commit -q -m "C2 task 15: install --system: preconditions, dry run, one pkexec-queued, line-only uninstall, check, trial

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

---

### Task 16: contact sheet: the polkit queue card and the C2 notification texts

The contact sheet (run live in Task 18) gains a polkit card with its queue line and, after the
cards, one text tile per C2 notification and terminal text, built from `notices` itself, so the
sheet shows exactly what the code writes: waiting (Brave; 2nd in line; an ssh behind fido2-token),
limit (polkit 60 s, ssh 2 min), interrupted (polkit, ssh with its terminal line), wrong PIN (with
and without the replug reminder), and the two waiting terminal lines.

**Files:**
- Modify: `tools/contact_sheet.py`
- Test (modify): `tests/test_contact_sheet.py`

**Interfaces:**
- Consumes: `notices` (all wording functions), `turns.Entry/PolkitEntry/KeyBusy/Verdict`, the polkit preview's `queue`.
- Produces: `contact_sheet.Notice(title, summary, body)`, `contact_sheet.notice_tiles() -> list[Notice]`, `contact_sheet.render_notice(n, path)`; card `polkit: password, someone queued`.

- [ ] **Step 1: Write the failing tests**

Modify `tests/test_contact_sheet.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/tests/test_contact_sheet.py b/tests/test_contact_sheet.py
index cebce9a..d357926 100644
--- a/tests/test_contact_sheet.py
+++ b/tests/test_contact_sheet.py
@@ -24,3 +24,22 @@ def test_every_card_previews_on_the_plain_backdrop_without_the_tag() -> None:
         data = json.loads(cs.payload(card, "#e68e0d", 2))
         assert (data["preview"], data["backdrop"], data["tag"]) == (True, True, False)
         assert card.plugin in ("ssh", "polkit")
+
+
+def test_notice_tiles_cover_every_c2_text() -> None:
+    tiles = cs.notice_tiles()
+    assert len({t.title for t in tiles}) == len(tiles)
+    summaries = "\n".join(t.summary for t in tiles)
+    for expected in ("Authorization waiting · next in line · auth-7f3a", "Authorization waiting · 2nd in line",
+                     "SSH login waiting · next in line", "Authorization cancelled: Brave had your security key for 60 s",
+                     "SSH login cancelled: Brave had your security key for 2 min",
+                     "Authorization cancelled: Brave opened your security key — run it again when Brave is done",
+                     "Wrong PIN for your security key: 7 tries left",
+                     "auth-turn: ssh ntw@office-tower-omarchy waits: security key in use by Brave"):
+        assert expected in summaries
+    assert all(t.body and not t.summary.startswith("@") for t in tiles)
+
+
+def test_polkit_queue_card_previews_the_queue_line() -> None:
+    card = next(c for c in cs.CARDS if c.title == "polkit: password, someone queued")
+    assert json.loads(cs.payload(card, "#e68e0d", 2))["queue"][0]["label"] == cs.SSH_HOST
```

- [ ] **Step 2: Run them to see them fail**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_contact_sheet.py
```

Expected: FAIL — `AttributeError: module 'contact_sheet' has no attribute 'notice_tiles'`; `StopIteration` for the queue card.

- [ ] **Step 3: Implement**

Modify `tools/contact_sheet.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/tools/contact_sheet.py b/tools/contact_sheet.py
index b2c90c6..4d964a2 100755
--- a/tools/contact_sheet.py
+++ b/tools/contact_sheet.py
@@ -1,6 +1,7 @@
 #!/usr/bin/python3 -I
 """Contact sheet of every auth card: each SSH and polkit state previewed on a plain backdrop,
-screenshotted, cropped and assembled into one labelled sheet.
+screenshotted, cropped and assembled into one labelled sheet, followed by the C2 notification and
+terminal texts (waiting, limit, taken mid-request, wrong PIN) rendered as text tiles.
 
 Uses the plugins' preview hooks (ntw.ssh-askpass `"preview": true`, `omarchy-shell ntw.polkit
 preview`): no reply, no input, no real request. Refuses while a real prompt may be live. Needs the
@@ -19,6 +20,11 @@ import time
 from dataclasses import dataclass
 from pathlib import Path
 
+sys.path[:0] = [str(Path(__file__).resolve().parent.parent / d) for d in ("lib", "polkit-dialog")]
+
+import notices  # noqa: E402
+from turns import Entry, KeyBusy, PolkitEntry, Verdict  # noqa: E402
+
 BACKDROP = (760, 520)  # logical px; PREVIEW_BACKDROP in both plugins' models
 SETTLE = 1.0  # seconds a card gets to draw before the screenshot
 SSH_HOST = "ntw@office-tower-omarchy"
@@ -82,9 +88,52 @@ CARDS: list[Card] = [
             orphanLabel="Authorize running '/usr/bin/true'"),
     _polkit("polkit: fingerprint", mode="fingerprint"),
     _polkit("polkit: plain label", mode="password", labelStyle="plain"),
+    _polkit("polkit: password, someone queued", mode="password",
+            queue=[{"state": "waiting", "label": SSH_HOST, "requester": "claude (pid 4711) in foot"}]),
 ]
 
 
+@dataclass(frozen=True)
+class Notice:
+    title: str
+    summary: str
+    body: str
+
+
+def notice_tiles() -> list[Notice]:
+    """Every C2 notification and terminal text, from the code that writes them (lib/notices.py)."""
+    pk: PolkitEntry = {"v": 2, "seq": 9, "kind": "polkit", "state": "waiting",
+                       "label": "Authorize running '/usr/bin/true'", "requester": "bash (pid 9120) in foot",
+                       "pid": 1, "pid_start": 1, "agent": [1, 1], "links": None, "helpers": [], "since": 0.0,
+                       "deadline": 60.0, "cancelled": False, "token": "auth-7f3a"}
+    ssh: Entry = {"v": 1, "seq": 4, "kind": "ssh", "state": "waiting", "label": "ntw@office-tower-omarchy",
+                  "requester": "claude (pid 4711) in foot", "pid": 1, "pid_start": 1, "token": "auth-0b1c"}
+    brave = Verdict(ready=False, place=1, busy=KeyBusy("Brave", "Brave (brave, pid 4120)", browser=True))
+    tool = Verdict(ready=False, place=1, busy=KeyBusy("fido2-token", "fido2-token (fido2-token, pid 77)"))
+    behind = Verdict(ready=False, place=2, ahead=ssh)
+    return [
+        Notice("polkit waiting: Brave", notices.waiting_summary(pk, 1), notices.waiting_body(pk, brave)),
+        Notice("polkit waiting: 2nd in line", notices.waiting_summary(pk, 2), notices.waiting_body(pk, behind)),
+        Notice("ssh waiting: fido2-token", notices.waiting_summary(ssh, 1), notices.waiting_body(ssh, tool)),
+        Notice("polkit limit", notices.limit_summary(pk, brave, 60), f"{pk['label']}, requested by {pk['requester']}."),
+        Notice("ssh limit", notices.limit_summary(ssh, brave, 120),
+               f"SSH login to {ssh['label']}, requested by {ssh['requester']}."),
+        Notice("polkit interrupted", notices.taken_summary(pk, "Brave"), f"{pk['label']}, requested by {pk['requester']}."),
+        Notice("ssh interrupted", notices.taken_summary(ssh, "Brave"),
+               "terminal: auth-turn: cancelled: security key taken by Brave"),
+        Notice("wrong PIN", notices.wrong_pin_summary(7), f"SSH login to {ssh['label']}, requested by {ssh['requester']}."),
+        Notice("wrong PIN, replug", notices.wrong_pin_summary(3),
+               f"SSH login to {ssh['label']}, requested by {ssh['requester']}. {notices.REPLUG}"),
+        Notice("terminals while waiting", notices.gate_line(ssh["label"], brave), notices.pkexec_line(brave)),
+    ]
+
+
+def render_notice(n: Notice, path: Path) -> None:
+    text = f"{n.summary}\n\n{n.body}".lstrip("@")   # caption: reads a file for a leading @
+    _run("magick", "-size", f"{BACKDROP[0]}x220", "-background", "#262626", "-fill", "#eeeeee",
+         "-font", "Adwaita-Sans", "-pointsize", "20", f"caption:{text}", str(path))
+
+
 def window_border(gradient: str) -> str:
     """hyprctl's col.active_border gradient ("ffe68e0d 0deg", AARRGGBB) as #RRGGBB, first colour."""
     m = re.match(r"\s*(?:0x)?([0-9a-fA-F]{8})\b", gradient)
@@ -155,6 +204,10 @@ def main(argv: list[str]) -> int:
             time.sleep(0.3)
         tiles += ["-label", card.title, str(tile)]
         print(f"  {i:2d}/{len(CARDS)} {card.title}")
+    for i, n in enumerate(notice_tiles(), len(CARDS) + 1):
+        tile = out / f"{i:02d}-notice.png"
+        render_notice(n, tile)
+        tiles += ["-label", n.title, str(tile)]
     sheet = out / "contact-sheet.png"
     _run("magick", "montage", *tiles, "-tile", "4x", "-geometry", "+12+12", "-background", "#1a1a1a", "-font", "Adwaita-Mono",
          "-fill", "#dddddd", "-pointsize", "18", str(sheet))
```

- [ ] **Step 4: Run the tests and the gate**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_contact_sheet.py
make gate
make test
```

Expected: `make gate` clean; `make test`: `510 passed`, `181 model tests pass`, `77 askpass model tests pass`, `all passed`.

- [ ] **Step 5: Commit**

```bash
git add tests/test_contact_sheet.py tools/contact_sheet.py
git commit -q -m "C2 task 16: contact sheet: polkit queue card and every C2 notification and terminal text

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

---

### Task 17: the pamtester trial: its user half (Steps 1–5), then the trial — LIVE, with the user present (Steps 6–13)

Before the real PAM file changes, the waiter runs against a throwaway PAM service
(`/etc/pam.d/auth-turn-trial`, `install.py install --system --trial`) under `pamtester`, as root in
a transient unit named like a helper (`auth-turn-trial@1-0-0-<uid>.service`), so it takes the uid
from its cgroup exactly as it does for polkit. v2 (controller ruling 8; reviews M1, F10, F-5, F-7):
the unit gets **the real helper unit's sandbox** — its `[Service]` settings and drop-ins from
`systemctl cat polkit-agent-helper@.service` (later settings win, list settings such as
`DeviceAllow`, `SystemCallFilter`, `RestrictAddressFamilies` accumulate, nothing about how the
helper is started) — plus `DeviceAllow=char-pts rw` for the pty and
`RuntimeMaxSec=90`, so a seccomp kill, an unreadable `/run/user` or a refused `/dev/log` shows up
here, and a unit left behind ends by itself. The user runs the trial in a separate terminal window they open (v3, re-review N2: a real
terminal, no `timeout` wrapper — `RuntimeMaxSec=90` bounds it; `!` is not a terminal), the
controller watches with read-only commands, and a cleanup step stops any leftover unit. `tools/pam_trial.py`
also stands in for a companion (it lists that pamtester in a polkit entry: cancelled, in its turn,
or waiting then in its turn) and has `force-turn` for Task 18's check that a PAM message shows a
hidden card. Steps 1–5 add and test it; Steps 6 onwards are live, install the C2 user side for the
first time, and record the results in `machines/omarchy-main.md`.

**Files:**
- Create: `tools/pam_trial.py`
- Test (create): `tests/test_pam_trial.py`

**Interfaces:**
- Consumes: `pam_waiter.parse_helper_unit(..., "auth-turn-trial")`, `turns.TurnList.register_polkit/claim_helpers/update_polkit/remove/live`, `turns.is_tombstone`, `procs`, `settings.tool("systemctl"|"pkexec-queued")`; `install.py install --system --trial`, `uninstall --system --trial` (Task 15); tests use `conftest.HELPER_UNIT_CAT`.
- Produces: `tools/pam_trial.py` (`LABEL`, `NOT_SANDBOX`, `ACCUMULATE`, `unit_name(uid)`, `sandbox_properties(cat_text) -> list[str]`, `trial_command(user, uid, cat_text, pkexec_queued) -> list[str]`, `helper_unit_text()`, `force_turn(tl) -> PolkitEntry | None`, `find_trial(table, uid)`, `stage(tl, helper, mode)`, CLI `command | run | cleanup | cancelled | turn | wait-then-turn [-s N] | force-turn`); the live results recorded in `machines/omarchy-main.md`.

- [ ] **Step 1: Write the failing tests**

Create `tests/test_pam_trial.py`:

```python
"""tools/pam_trial.py: finding the trial's pamtester and staging the entry the waiter obeys."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

import pam_trial
import procs
import turns
from conftest import HELPER_UNIT_CAT

if TYPE_CHECKING:
    from pathlib import Path

    from conftest import FakeSystem

UNIT = "0::/system.slice/auth-turn-trial@1-0-4242-{uid}.service"


def test_find_trial_only_in_a_trial_unit_of_this_uid(fake: FakeSystem) -> None:
    uid = os.getuid()
    fake.process(50, "pamtester", start_ticks=900, cgroup="0::/user.slice/session-2.scope")
    fake.process(51, "pamtester", start_ticks=901, cgroup=UNIT.format(uid=uid + 1))
    assert pam_trial.find_trial(procs.scan(), uid) is None
    fake.process(52, "pamtester", start_ticks=902, cgroup=UNIT.format(uid=uid))
    assert pam_trial.find_trial(procs.scan(), uid) == (52, 902, 1, 4242)


def test_stage_lists_the_pamtester_in_each_mode() -> None:
    tl = turns.TurnList()
    for i, (mode, state, cancelled) in enumerate((("cancelled", "waiting", True), ("turn", "turn", False),
                                                  ("wait-then-turn", "waiting", False))):
        entry = pam_trial.stage(tl, (os.getpid(), 10_000 + i, 1, 4242), mode)
        read = tl.get(entry["seq"])
        assert read is not None
        assert read["kind"] == "polkit"
        assert (read["state"], read["cancelled"]) == (state, cancelled)
        assert read["helpers"] == [[os.getpid(), 10_000 + i, 1]]
        tl.remove(entry["seq"])


def test_the_trial_unit_gets_the_helpers_sandbox_the_pty_and_a_run_limit() -> None:
    """Controller ruling 8 / plan review M1: the drop-in's ProtectHome=read-only wins, DeviceAllow
    accumulates, nothing about how the helper is started comes along."""
    argv = pam_trial.trial_command("ntw", 1000, HELPER_UNIT_CAT, "/x/pkexec-queued")
    assert argv[:7] == ["/x/pkexec-queued", "/usr/bin/systemd-run", "--pty", "--wait", "--quiet", "--collect",
                        "--unit=auth-turn-trial@1-0-0-1000.service"]
    props = [argv[i + 1] for i, a in enumerate(argv) if a == "-p"]
    assert "ProtectHome=read-only" in props
    assert "ProtectHome=yes" not in props
    assert "PrivateDevices=no" in props
    assert [x for x in props if x.startswith("DeviceAllow=")] == [
        "DeviceAllow=/dev/null rw", "DeviceAllow=/dev/urandom r", "DeviceAllow=char-hidraw rw", "DeviceAllow=char-pts rw"]
    for wanted in ("MemoryDenyWriteExecute=yes", "SystemCallFilter=@system-service", "RestrictAddressFamilies=AF_UNIX",
                   "ProtectSystem=strict", "PrivateNetwork=yes", "RuntimeMaxSec=90"):
        assert wanted in props
    assert not any(x.startswith(("ExecStart=", "StandardInput=", "Type=")) for x in props)
    assert argv[-4:] == ["/usr/bin/pamtester", "auth-turn-trial", "ntw", "authenticate"]


def test_force_turn_marks_the_newest_live_request(tmp_path: Path) -> None:
    tl = turns.TurnList()
    assert pam_trial.force_turn(tl) is None
    tl.register_polkit(os.getpid(), "x", "", agent=(1, 1), token="auth-1", limit=60)
    b = tl.register_polkit(os.getpid(), "y", "", agent=(1, 1), token="auth-2", limit=60)
    done = pam_trial.force_turn(tl)
    assert done is not None
    assert (done["seq"], done["state"]) == (b["seq"], "turn")


def test_list_settings_accumulate_across_drop_ins() -> None:
    text = HELPER_UNIT_CAT + "\n[Service]\nSystemCallFilter=~@privileged\nRestrictAddressFamilies=AF_NETLINK\n"
    props = pam_trial.sandbox_properties(text)
    assert [p for p in props if p.startswith("SystemCallFilter=")] == [
        "SystemCallFilter=@system-service", "SystemCallFilter=~@privileged"]
    assert "RestrictAddressFamilies=AF_UNIX" in props
    assert "RestrictAddressFamilies=AF_NETLINK" in props
    reset = pam_trial.sandbox_properties(HELPER_UNIT_CAT + "\n[Service]\nDeviceAllow=\n")
    assert not any(p.startswith("DeviceAllow=") for p in reset)
```

- [ ] **Step 2: Run them to see them fail**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_pam_trial.py
```

Expected: FAIL — `ModuleNotFoundError: No module named 'pam_trial'`.

- [ ] **Step 3: Implement**

Create `tools/pam_trial.py`:

```python
#!/usr/bin/python3 -I
"""The pamtester trial's user half: it stands in for a polkit companion for one pamtester run.

The root waiter is first tried on a throwaway PAM service, /etc/pam.d/auth-turn-trial (install.py
install --system --trial), with pamtester run as root in a transient unit named like a polkit
helper (auth-turn-trial@1-0-0-<uid>.service) and given the real helper unit's sandbox (its
[Service] settings and drop-ins from `systemctl cat`, plus the pty and a 90 s run limit), so the
waiter takes the uid from its cgroup, reads /run/user and logs exactly as it does for polkit.

    tools/pam_trial.py command                print the pkexec-queued systemd-run ... pamtester line
    tools/pam_trial.py run                    run that line (the user does, in their own terminal)
    tools/pam_trial.py cleanup                stop a trial unit left behind (one polkit card)
    tools/pam_trial.py cancelled              stand in: the waiter skips pam_u2f at once
    tools/pam_trial.py turn                   stand in: the waiter lets pam_u2f run at once
    tools/pam_trial.py wait-then-turn [-s N]  stand in: waiting for N seconds (default 3), then the turn
    tools/pam_trial.py force-turn             mark the newest live polkit request "turn" (Task 18's
                                              check that a PAM message shows a hidden card)

The stand-in modes wait for that pamtester, write a polkit entry that lists it, and remove the entry
when pamtester ends. They write to the real turn list: run them only while nothing else
authenticates.
"""

from __future__ import annotations

import argparse
import os
import pwd
import shlex
import subprocess
import sys
import time
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent / d) for d in ("lib", "polkit-dialog")]

import procs  # noqa: E402
import settings  # noqa: E402
from pam_waiter import parse_helper_unit  # noqa: E402
from turns import PolkitEntry, TurnList, is_tombstone  # noqa: E402

LABEL = "Authorize running 'pamtester trial'"
# Settings of the helper unit that concern how it is started, not its sandbox.
NOT_SANDBOX = frozenset({"ExecStart", "Type", "StandardInput", "StandardOutput", "StandardError",
                         "SuccessExitStatus"})
# List settings: every line adds, an empty one resets (systemd.exec); the rest: the last one wins.
ACCUMULATE = frozenset({"DeviceAllow", "SystemCallFilter", "RestrictAddressFamilies", "ReadWritePaths",
                        "ReadOnlyPaths", "InaccessiblePaths", "SystemCallArchitectures", "CapabilityBoundingSet"})


def unit_name(uid: int) -> str:
    return f"auth-turn-trial@1-0-0-{uid}.service"


def sandbox_properties(cat_text: str) -> list[str]:
    """The helper unit's effective [Service] sandbox, from `systemctl cat` (the unit, then its
    drop-ins in order: later settings win; list settings accumulate), as systemd-run -p values."""
    single: dict[str, str] = {}
    multi: dict[str, list[str]] = {}
    section = ""
    for raw in cat_text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line
            continue
        key, sep, value = line.partition("=")
        if section != "[Service]" or not sep or key in NOT_SANDBOX:
            continue
        if key in ACCUMULATE:
            multi[key] = [] if value == "" else [*multi.get(key, []), value]
        else:
            single[key] = value
    return [f"{k}={v}" for k, v in single.items()] + [f"{k}={v}" for k, vs in multi.items() for v in vs]


def trial_command(user: str, uid: int, cat_text: str, pkexec_queued: str) -> list[str]:
    props = [*sandbox_properties(cat_text), "DeviceAllow=char-pts rw", "RuntimeMaxSec=90"]
    return [pkexec_queued, "/usr/bin/systemd-run", "--pty", "--wait", "--quiet", "--collect",
            f"--unit={unit_name(uid)}", *(x for prop in props for x in ("-p", prop)),
            "/usr/bin/pamtester", "auth-turn-trial", user, "authenticate"]


def helper_unit_text() -> str:
    tool = settings.tool("systemctl")
    if tool is None:
        raise SystemExit("pam_trial.py: no systemctl")
    done = subprocess.run([tool, "cat", "polkit-agent-helper@.service"], capture_output=True, text=True,
                          timeout=10, check=False, stdin=subprocess.DEVNULL)
    if done.returncode != 0 or "[Service]" not in done.stdout:
        raise SystemExit("pam_trial.py: cannot read polkit-agent-helper@.service")
    return done.stdout


def force_turn(tl: TurnList) -> PolkitEntry | None:
    """The newest live polkit request, marked "turn" (its waiter then runs pam_u2f)."""
    live = [e for e in tl.live() if e["kind"] == "polkit" and not is_tombstone(e)]
    if not live:
        return None
    return tl.update_polkit(live[-1]["seq"], state="turn")


def find_trial(table: procs.Table, uid: int) -> tuple[int, int, int, int] | None:
    """(pid, start, counter, peer) of a live pamtester in an auth-turn-trial unit of this uid."""
    for p in sorted(table.procs.values(), key=lambda q: q.pid):
        if p.comm != "pamtester" or p.state == "Z":
            continue
        unit = parse_helper_unit(procs.cgroup(p.pid), "auth-turn-trial")
        if unit is not None and unit.uid == uid:
            return p.pid, p.start, unit.nr, unit.peer
    return None


def stage(tl: TurnList, helper: tuple[int, int, int, int], mode: str) -> PolkitEntry:
    """The entry the waiter will obey: listing the pamtester, cancelled or in its turn or waiting."""
    pid, start, nr, peer = helper
    entry = tl.register_polkit(os.getpid(), LABEL, "pam_trial.py", agent=(peer, 0), token="auth-trial",
                               limit=60)
    claimed = tl.claim_helpers(entry["seq"], [(pid, start, nr)])
    if claimed is None or not claimed["helpers"]:
        raise SystemExit("pam_trial.py: could not list the pamtester (an older helper mark?)")
    if mode == "cancelled":
        tl.update_polkit(entry["seq"], cancelled=True)
    elif mode == "turn":
        tl.update_polkit(entry["seq"], state="turn")
    return claimed


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="pam_trial.py")
    p.add_argument("mode", choices=["command", "run", "cleanup", "cancelled", "turn", "wait-then-turn",
                                    "force-turn"])
    p.add_argument("-s", "--seconds", type=float, default=3.0)
    args = p.parse_args(argv)
    uid = os.getuid()
    pq = settings.tool("pkexec-queued")
    if args.mode in ("command", "run"):
        if pq is None:
            raise SystemExit("pam_trial.py: no pkexec-queued")
        argv_ = trial_command(pwd.getpwuid(uid).pw_name, uid, helper_unit_text(), pq)
        if args.mode == "command":
            print(shlex.join(argv_))
            return 0
        os.execv(argv_[0], argv_)
    if args.mode == "cleanup":
        ctl = settings.tool("systemctl")
        if ctl is None or pq is None:
            raise SystemExit("pam_trial.py: no systemctl or pkexec-queued")
        state = subprocess.run([ctl, "is-active", unit_name(uid)], capture_output=True, text=True, check=False)
        if state.stdout.strip() not in ("active", "activating"):
            print(f"pam_trial.py: no {unit_name(uid)} running")
            return 0
        return subprocess.run([pq, ctl, "stop", unit_name(uid)], check=False).returncode
    tl = TurnList()
    if args.mode == "force-turn":
        done = force_turn(tl)
        print(f"pam_trial.py: {'request ' + str(done['seq']) + ' set to turn' if done else 'no live polkit request'}")
        return 0 if done else 1
    print("pam_trial.py: start pamtester now (60 s)", flush=True)
    end = time.monotonic() + 60
    helper = None
    while helper is None and time.monotonic() < end:
        helper = find_trial(procs.scan(), uid)
        if helper is None:
            time.sleep(0.05)
    if helper is None:
        print("pam_trial.py: no pamtester in an auth-turn-trial unit appeared", file=sys.stderr)
        return 1
    began = time.monotonic()
    entry = stage(tl, helper, args.mode)
    print(f"pam_trial.py: pamtester {helper[0]} listed as {args.mode}", flush=True)
    try:
        if args.mode == "wait-then-turn":
            time.sleep(args.seconds)
            tl.update_polkit(entry["seq"], state="turn")
            print(f"pam_trial.py: turn after {time.monotonic() - began:.1f} s", flush=True)
        while procs.alive(helper[0], helper[1]):
            time.sleep(0.1)
        print(f"pam_trial.py: pamtester ended after {time.monotonic() - began:.1f} s", flush=True)
    finally:
        tl.remove(entry["seq"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
```

Then `chmod +x tools/pam_trial.py`.

- [ ] **Step 4: Run the tests and the gate**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_pam_trial.py
make gate
make test
```

Expected: `make gate` clean; `make test`: `515 passed`, `181 model tests pass`, `77 askpass model tests pass`, `all passed`.

- [ ] **Step 5: Commit**

```bash
git add tests/test_pam_trial.py tools/pam_trial.py
git commit -q -m "C2 task 17: tools/pam_trial.py, the pamtester trial's user half

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

From here on the user is present for every step. **Before every command that can show a prompt, say which prompt appears and what to do with it**, and check `tools/in_flight.py` says `nothing in flight` (before each step; never `pgrep -f`). Root commands go through `pkexec-queued` (each shows the polkit card: the user approves it with the key). The trial itself runs in a separate terminal window the user opens; the agent only watches with read-only commands. Ways back at any point: `/usr/bin/python3 -I install.py uninstall --system --trial` removes the trial; `/usr/bin/python3 -I install.py rollback` re-activates the previous (C1) release, with no polkit prompt.

- [ ] **Step 6: Install the user side (no system change) and restart the shell**

Optional first (fidelity F-19, so a problem can be told apart from C2's): the installed release is `a00e89d`, before C1's flow-change guard. With the user's OK, install C1's head alone, from the C1 worktree (clean, `723039a`): `cd /mnt/workspace/workspaces/omarchy-auth-prompts-c1 && /usr/bin/python3 -I install.py install --no-restart`, the guarded restart below (its guard is the C2 worktree's `/mnt/workspace/workspaces/omarchy-auth-prompts-c2/tools/in_flight.py`), and one `pkexec-queued /usr/bin/true` (say: "a polkit card; approve it with your key"). Then back to the C2 worktree.

```bash
git status --short                       # clean: install refuses a dirty tree
make gate && make test
tools/in_flight.py; auth-turn list        # nothing in flight, nothing pending
/usr/bin/python3 -I install.py install --no-restart
/usr/bin/python3 -I install.py status     # "drift": []
```

Expected: `Active release: <version>` (it refuses while an `auth-turn` gate, watchdog or wait runs: let those finish). Tell the user: the C2 user side is active (the companion, the ssh gate on the key scan, the queue line); `/etc` is untouched and polkit requests still run `pam_u2f` at once (no waiter yet, so every companion says `turn`).

Then the guarded restart: run `tools/in_flight.py`; when it says `nothing in flight` (no pkexec, no polkit helper, no askpass card or FIFO) say "the shell restarts now (the bar blinks)" and run `setsid omarchy-restart-shell >/dev/null 2>&1 </dev/null &`, then `journalctl --user --since "-30 s" -o cat | grep "polkit agent registered"`.

- [ ] **Step 7: Smoke test of the new card**

Say: "a polkit card appears at once; approve it with your key". In a second terminal run `watch -n 0.3 auth-turn list` first, then (timeout 120 s):

```bash
tools/in_flight.py && pkexec-queued /usr/bin/true; echo "exit $?"
journalctl --user --since "-2 min" -o cat | grep -i -e "omarchy polkit" -e TypeError -e ReferenceError
```

Expected: the card as before (within ~0.3 s), `exit 0`; while it was up the list showed `1 pkexec locked pkexec /usr/bin/true …` and `2 polkit turn Authorize running '/usr/bin/true' — bash (pid …) in …` (linked: the polkit entry carries the pkexec entry's requester); no QML errors.

- [ ] **Step 8: pamtester**

```bash
command -v pamtester || echo missing
```

If it is missing, ask the user whether they want to install it themselves from the AUR (`yay -S pamtester`; do not install it for them). If they decline, skip Steps 9–13, write "pamtester trial skipped" in `machines/omarchy-main.md`, and go to Task 18 (its real requests exercise the waiter).

- [ ] **Step 9: The trial service**

Say: "one polkit card for pkexec appears (approve it); it installs the waiter under /usr/local/lib/omarchy-auth-prompts and writes /etc/pam.d/auth-turn-trial; /etc/pam.d/polkit-1 is not touched". Timeout 180 s.

```bash
mkdir -p /tmp/claude-1000/c2-measure && cp /etc/pam.d/polkit-1 /tmp/claude-1000/c2-measure/polkit-1.before
tools/in_flight.py && /usr/bin/python3 -I install.py install --system --trial
cat /etc/pam.d/auth-turn-trial
cmp /etc/pam.d/polkit-1 /tmp/claude-1000/c2-measure/polkit-1.before && echo polkit-1-unchanged
ls -l /usr/local/lib/omarchy-auth-prompts/bin /usr/local/lib/omarchy-auth-prompts/lib
tools/pam_trial.py command
```

Expected: `/etc/pam.d/auth-turn-trial: written (a copy of polkit-1 with our line)`; the trial file is polkit-1 with `auth      [success=1 default=ignore]  pam_exec.so quiet quiet_log /usr/local/lib/omarchy-auth-prompts/bin/auth-turn-pam` directly above `pam_u2f`; `polkit-1-unchanged`; the files are `root root`, `-rwxr-xr-x` / `-rw-r--r--`; `command` prints `pkexec-queued /usr/bin/systemd-run --pty --wait --quiet --collect --unit=auth-turn-trial@1-0-0-<uid>.service -p ProtectSystem=strict … -p ProtectHome=read-only … -p DeviceAllow=char-pts rw -p RuntimeMaxSec=90 /usr/bin/pamtester auth-turn-trial <user> authenticate`. Show it to the user.

- [ ] **Step 10: Trial A — nothing lists the helper (the fallback)**

Ask the user to open a **new terminal window** (not the `!` prefix: that is not a terminal, and pamtester must prompt and read Enter in a real one) and paste, without any `timeout` wrapper (`RuntimeMaxSec=90` ends the unit by itself; a `timeout` would stop `systemd-run --pty` in the background):

```bash
cd /mnt/workspace/workspaces/omarchy-auth-prompts-c2 && tools/pam_trial.py run
```

Say before: "first a polkit card for pkexec (approve it); then, in that window, pamtester asks for a touch about 2 s after it starts (touch the key)". While it runs, the agent watches read-only: `systemctl is-active auth-turn-trial@1-0-0-$(id -u).service` and `journalctl -t auth-turn-pam --since "-3 min" -o cat`. After the user says it ended:

```bash
tools/pam_trial.py cleanup                # no unit left: "no auth-turn-trial@… running"
journalctl -t auth-turn-pam --since "-3 min" -o cat
```

Expected: a pause of about 2 s, `Please touch the FIDO authenticator.`, then `pamtester: successfully authenticated`; the journal says `no entry lists this helper: running pam_u2f` — the waiter ran **under the helper's sandbox** (a seccomp kill or a hidden `/run/user` would show as no line, or as `runtime directory refused`). If `cleanup` finds the unit still running, it stops it (one polkit card: say so first).

- [ ] **Step 11: Trial B — cancelled: the skip ends promptly**

Start the stand-in with the Bash tool's `run_in_background`: `tools/pam_trial.py cancelled` (it waits up to 60 s for the pamtester). Say: "in that window, paste the same line again: a polkit card for pkexec (approve it); then pamtester shows `Password:` at once, with no touch prompt: just press Enter (an empty password fails)".

Expected: no touch prompt; `Password:` within about half a second of pamtester starting; after Enter `pamtester: Authentication failure`; the stand-in prints `pamtester <pid> listed as cancelled` and `pamtester ended after <t> s`; the journal says `request cancelled or superseded: skipping pam_u2f`. Record the time to `Password:`. Run `tools/pam_trial.py cleanup`.

- [ ] **Step 12: Trials C and D — the turn, at once and after a wait**

Stand-in `tools/pam_trial.py turn` (background), then the user pastes the line again in that window (say: "a polkit card, then a touch prompt at once: touch the key"). Expected: the touch prompt with no 2 s pause, `successfully authenticated`.

Stand-in `tools/pam_trial.py wait-then-turn -s 3` (background), then the same (say: "a polkit card, then about 3 s of nothing, then a touch prompt"). Expected: the touch prompt about 3 s after pamtester starts (`turn after 3.0 s` from the stand-in). Run `tools/pam_trial.py cleanup` after each.

- [ ] **Step 13: Remove the trial and record**

Say: "one polkit card for pkexec (approve it)". Timeout 180 s.

```bash
tools/in_flight.py && /usr/bin/python3 -I install.py uninstall --system --trial
ls /usr/local/lib/omarchy-auth-prompts 2>&1; ls /etc/pam.d/auth-turn-trial 2>&1
```

Expected: `/etc/pam.d/auth-turn-trial: removed`; both `ls` say `No such file or directory`.

Add to `machines/omarchy-main.md` under "C2 measurements" the four trial results (pause before the touch prompt in A, time to `Password:` in B, C at once, D after ~3 s) and the journal lines, then:

```bash
git add machines/omarchy-main.md
git commit -q -m "C2 pamtester trial in the helper's sandbox: fallback, skip, turn and wait-then-turn

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

---

### Task 18: install the root waiter and test end to end — LIVE, with the user present

**Files:**
- Modify: `machines/omarchy-main.md` (installed state and live results)

**Interfaces:**
- Consumes: everything above, installed: the user side (Task 17 Step 6) and now `install.py install --system` (Task 15); `tools/pam_trial.py force-turn` (Task 17).
- Produces: `/usr/local/lib/omarchy-auth-prompts/` and our line in `/etc/pam.d/polkit-1`; the live results.

The user is present for all of it. **Before every step**: `tools/in_flight.py` says `nothing in flight` (by process name; never `pgrep -f`/`pkill -f`, which match the agent's own shell); say which prompt appears and what to do. Root commands go through `pkexec-queued`. Rules for this task (controller rulings 9 and the re-review): **no browser uses the key while a request of ours waits for a touch** (Brave's window is open only while our request waits for its *turn*, hidden, or before it starts); the FIDO node is found from sysfs, never by number, **inside every command that uses it** (no variable survives between Bash calls): `$(/usr/bin/python3 -I -c 'import sys; sys.path[:0] = ["lib", "polkit-dialog"]; import keys; print(*keys.devices())')`, run from the worktree; a process is signalled only by a pid found by name and shown first; the user is never asked to type into a terminal while a card holds the keyboard. The non-interactive D-Bus clients (`systemctl`, `busctl`) are run by the agent with the Bash tool's `run_in_background` and a timeout of their limit plus 60 s (the user only answers cards and notifications); anything that prompts in a terminal (the ssh logins) runs in a separate terminal window the user opens — never with the `!` prefix, which is not a terminal. The polkit requests that must wait hidden come from D-Bus clients, not from `pkexec` (`pkexec-queued` waits on the key itself, Step 5). `systemd-timesyncd` is restarted only because that is harmless.

**Ways back**, in this order: close whatever holds the key (`auth-turn list` names it); `/usr/bin/python3 -I install.py rollback` and the guarded shell restart (no polkit needed: the waiter then finds no companion and runs `pam_u2f` after 2 s, rehearsed in Step 3); `/usr/bin/python3 -I install.py uninstall --system` (one polkit card); and only if polkit itself no longer works, ask the user to type `sudo /usr/bin/python3 -I /usr/local/lib/omarchy-auth-prompts/lib/system_apply.py uninstall` (tested in Task 15; `sudo` is untouched by all of this).

"Brave's security-key window" below means: in Brave, a site's "sign in with a security key" (e.g. https://webauthn.io, "Authenticate") left open, never touched; the user closes it with its Cancel button when asked.

- [ ] **Step 1: Dry run**

```bash
tools/in_flight.py && /usr/bin/python3 -I install.py install --system --dry-run
```

Expected: no refusal; the diff adds exactly `+auth      [success=1 default=ignore]  pam_exec.so quiet quiet_log /usr/local/lib/omarchy-auth-prompts/bin/auth-turn-pam` above the `pam_u2f` line; the five files; the three ways back. Show it to the user; go on only with their OK.

- [ ] **Step 2: Install**

Say: "one polkit card for pkexec (approve it with your key); from then on every polkit request goes through the waiter". Timeout 180 s.

```bash
tools/in_flight.py && /usr/bin/python3 -I install.py install --system
cat /etc/pam.d/polkit-1
```

Expected: `/etc/pam.d/polkit-1: changed (backup /var/lib/omarchy-auth-prompts/backups/polkit-1.<stamp>)`, then only `ok` lines from the check, including `ok   Quickshell 0.3.1-1.1 (patched)` and no `warn` about the running Quickshell.

- [ ] **Step 3: Check the emergency copy, rehearse the way back without polkit, then come back** (controller ruling 1)

First the root-owned copy the emergency line runs (read-only, no root):

```bash
ls -l /usr/local/lib/omarchy-auth-prompts/lib/
/usr/bin/python3 -I /usr/local/lib/omarchy-auth-prompts/lib/system_apply.py --help
```

Expected: `system_apply.py`, `pam_edit.py`, `pam_waiter.py`, `fido_locks.py`, all `root root`, `-rw-r--r--`; `--help` prints the usage (`{install,uninstall,trial,trial-remove}`) and exits 0 — the copy imports what it needs from its own directory. Then, while polkit still works, before any scenario:

```bash
/usr/bin/python3 -I install.py rollback --no-restart
```

Then the guarded restart (`tools/in_flight.py` says `nothing in flight`; say "the shell restarts now"; `setsid omarchy-restart-shell >/dev/null 2>&1 </dev/null &`). Say: "a polkit card appears; the touch prompt comes about 2 s later than usual; approve it". `tools/in_flight.py && time pkexec-queued /usr/bin/true` (timeout 120 s) — expected: the (C1) card, the touch about 2 s later, `exit 0`; `journalctl -t auth-turn-pam --since "-2 min" -o cat` says `no entry lists this helper: running pam_u2f`. Then come back: `/usr/bin/python3 -I install.py install --no-restart`, the guarded restart again, and `time pkexec-queued /usr/bin/true` (say: "the card at once; approve it") — expected: the card within ~0.5 s, `exit 0`, no new journal line (a normal turn is not logged).

- [ ] **Step 4: A PAM message shows a hidden card** (spec B1 invariant; fidelity F-4)

Hold the key's lock with a program that opens the node and never talks to the key (`flock`), so a request waits hidden; then pause its companion and let the waiter run `pam_u2f` behind its back: the card must appear when PAM speaks, though the companion still says `waiting`. Each command below is its own Bash call; nothing is signalled by pattern.

1. Say: "nothing will ask you anything for a moment". Start with the Bash tool's `run_in_background` (timeout 150 s): `flock "$(/usr/bin/python3 -I -c 'import sys; sys.path[:0] = ["lib", "polkit-dialog"]; import keys; print(*keys.devices())')" sleep 90`. Then `auth-turn list` shows `  key    flock (pid N) — holds the key`; note that pid N (from this line).
2. Say: "a card may show for a moment and hide; after 1.5 s a notification says the key is in use by flock; do not type anything". Start with `run_in_background` (timeout 180 s): `busctl call --timeout=120 --allow-interactive-authorization=yes org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager RestartUnit ss systemd-timesyncd.service replace`. Record whether a short flash was seen and how long it seemed (Task 3's estimate).
3. When the notification is up: `tools/in_flight.py companions` prints one `pid start` line: show that pid to the user, then `kill -STOP <that pid>` (the companion can no longer speak); then `kill <N>` (the `flock` from step 1: the key is free); then `tools/pam_trial.py force-turn` (the waiter sees `turn` and runs `pam_u2f`).
4. Say: "the card appears with the touch prompt: approve it". Expected: the card within about a second, the touch prompt, `busctl` succeeds. Then `kill -CONT <the companion's pid>`.

- [ ] **Step 5: `pkexec-queued` waiting on Brave**

Ask the user to open Brave's security-key window. `auth-turn list` — expected: `  key    Brave (brave, pid <n>) — has the key open, not queued`. Say: "no card yet; a notification says the key is in use by Brave; then close Brave's window: the card appears; approve it". Run with `run_in_background`: `timeout 120 pkexec-queued /usr/bin/true` (its output shows the terminal line). Expected: `pkexec-queued: waiting: security key in use by Brave (Ctrl-C to cancel)`; a critical toast `Authorization waiting · next in line · auth-xxxx` with the body `pkexec /usr/bin/true — your security key is in use by Brave. Finish or close Brave's security-key window. Click to cancel.`; after the close, the toast goes and the card appears; `exit 0`.

- [ ] **Step 6: A D-Bus request waits hidden, then shows with the input guard**

Brave's window open again. The agent starts with `run_in_background` `timeout 90 systemctl restart systemd-timesyncd`. Say first: "a card may show for a moment (it ignores keys) and hide; the keyboard is then yours; after 1.5 s a notification; click into a text editor window (not a terminal) and keep typing for a few seconds, then close Brave's window with the mouse: the card appears and ignores keys for a moment; approve it with your key".

While it waits: `auth-turn list` shows the key line and `1 polkit waiting Authentication is required to restart 'systemd-timesyncd.service'.` (systemd's message); `hyprctl layers | grep -c omarchy-polkit` prints 0 (no layer). Expected after the close: the card at once; letters typed at that moment do not land in it; touch; the command succeeds; toast gone.

- [ ] **Step 7: A click on the waiting notification cancels; a client that gives up is a quiet end**

Brave's window open. The agent starts `timeout 90 systemctl restart systemd-timesyncd` in the background; say: "no card stays up; click the notification when it appears". Expected: the toast goes, `systemctl` fails (authorization dismissed), `auth-turn list` shows no polkit line within ~1 s, and `journalctl -t auth-turn-pam --since "-1 min" -o cat` says `request cancelled or superseded: skipping pam_u2f`.

Again, with Brave's window open and no click (say: "do nothing for 30 s"): `systemctl` fails by itself after 25 s (its D-Bus timeout); expected: the toast goes with it, no "cancelled" notification, and `tail -3 ~/.local/state/omarchy-auth-prompts/events.log` has no `polkit-limit` line.

- [ ] **Step 8: The 60 s limit**

Brave's window open. The agent starts `timeout 180 busctl call --timeout=120 --allow-interactive-authorization=yes org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager RestartUnit ss systemd-timesyncd.service replace` in the background; say: "no card stays up; wait a minute: a notification says the authorization was cancelled because Brave had the key". Expected: at 60 s the waiting toast is replaced by `Authorization cancelled: Brave had your security key for 60 s` (body: the label); `busctl` fails; `tail -1 ~/.local/state/omarchy-auth-prompts/events.log` has `"kind": "polkit-limit"`. The user closes Brave's window.

- [ ] **Step 9: The lock screen while a request waits hidden**

Brave's window open. The agent starts `timeout 90 systemctl restart systemd-timesyncd` in the background; say: "no card stays up; lock the screen (Super+Ctrl+L), wait 2 s, unlock". Expected: the request is cancelled while locked (`systemctl` fails), and after unlock the notice `Privileged request blocked` names it. The user closes Brave's window.

- [ ] **Step 10: ssh waits on Brave**

Only with the user's agreement to a fresh security-key login. Brave's window open. Say: "in a separate terminal window, run `ssh -o ControlPath=none old-tower true`: it waits, that terminal and a notification `SSH login waiting` say why; close Brave's window, then enter the PIN and touch as usual" (the gate stops the ssh after 2 min of waiting by itself). Expected: `auth-turn: ssh ntw@office-tower-omarchy waits: security key in use by Brave`, the toast, then the normal login after the close.

- [ ] **Step 11: Mid-request: fido2-token takes the key in an ssh gap**

(The polkit mid-request rule is covered by Task 10's tests; live it is checked for ssh only, the spec's case, with no browser on the key.) Say: "when I say go, run `ssh -o ControlPath=none old-tower true` in a separate terminal window and leave the PIN prompt unanswered: about 20 s later a read of the key's info takes it, and the ssh stops by itself". Start, with the Bash tool's `run_in_background`, `sleep 20; tools/in_flight.py >/dev/null && fido2-token -I "$(/usr/bin/python3 -I -c 'import sys; sys.path[:0] = ["lib", "polkit-dialog"]; import keys; print(*keys.devices())')"` (from the worktree; a locking read of the key's info: no PIN, no touch; skipped if anything is in flight), then say "go". Expected: at ~20 s the user's terminal shows `auth-turn: cancelled: security key taken by fido2-token` and ssh ends; toast `SSH login cancelled: fido2-token opened your security key — run it again when fido2-token is done`; `"kind": "ssh-taken"` in the log.

- [ ] **Step 12: Wrong PIN (only if the user agrees to spend one PIN try)**

The user runs `ssh -o ControlPath=none old-tower true` in a separate terminal window and types a wrong PIN once. Expected: the login fails, then `Wrong PIN for your security key: <n> tries left` (one fewer than the queue line showed), `"kind": "ssh-wrong-pin"` in the log. A correct PIN on the next login resets the key's count; tell the user.

- [ ] **Step 13: The contact sheet**

Say: "about 30 cards flash on the focused monitor; nothing is a real request". `tools/in_flight.py && timeout 300 tools/contact_sheet.py /tmp/claude-1000/c2-contact` — show `/tmp/claude-1000/c2-contact/contact-sheet.png` to the user (the polkit queue card and the ten C2 text tiles at the end) and note any wording they want changed (a follow-up commit in `lib/notices.py` and its tests).

- [ ] **Step 14: Final checks and record**

```bash
/usr/bin/python3 -I install.py install --system --check
journalctl -t auth-turn-pam --since today -o cat | sort | uniq -c
auth-turn list
ls /run/user/$(id -u)/omarchy-auth-prompts/notices/ 2>/dev/null
```

Expected: all `ok`; the journal shows only the lines the steps above explain (Step 3's fallback, the skips of Steps 7–9; never `no entry lists this helper` during a normal C2 request: if it appears, the claim took longer than 2 s — record it, and raise `claim_wait` as in Task 3 Step 6); the list is empty; no notice markers left.

Write in `machines/omarchy-main.md`: what is installed (`/usr/local/lib/omarchy-auth-prompts/`, the PAM line and its backup, the release version), the ways back, and Steps 3–12's results with times (including the show-then-hide flash). Then:

```bash
git add machines/omarchy-main.md
git commit -q -m "C2 installed on omarchy-main: root waiter, ways back rehearsed, live results

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

---

### Task 19: docs

**Files:**
- Modify: `README.md`, `CLAUDE.md`, `skills/security-keys/SKILL.md`, `machines/omarchy-main.md` (if anything is still missing), `docs/superpowers/specs/2026-10-06-c2-key-busy-turns-design.md` (only with the spec owner's OK: the "Spec text to amend" list in this plan's header)
- Modify (in `~/machine-configuration-omarchy-main`): `yubikey/README.md`, `skills/omarchy-main/SKILL.md`

**Interfaces:**
- Consumes: the behaviour shipped in Tasks 1–18.
- Produces: the docs that tell people and agents how C2 behaves.

- [ ] **Step 1: README.md**

Replace the section "In progress: one turn for every prompt" with "One turn for every prompt (C1 + C2)" covering: a request shows no card until its turn and a free key; the waiting notification (critical, click to cancel) and the limits (polkit 60 s, ssh 2 min, total waiting); `auth-turn list` (outside programs first, `lock`/`open`/`waiting`); a program taking the key mid-request cancels ours (polkit only while `pam_u2f` is on the key); the wrong-PIN notification; the root waiter (`install.py install --system`, `--check`, `uninstall --system`; it obeys the companion; exit 0 only skips `pam_u2f`, never grants); the prerequisites (the patched Quickshell `0.3.1-1.1`, running, the socket-activated helper with pam-u2f's sandbox drop-in, `cue` on the `pam_u2f` line); the ways back (`install.py rollback`; `install.py uninstall --system`; the emergency `sudo /usr/bin/python3 -I /usr/local/lib/omarchy-auth-prompts/lib/system_apply.py uninstall` only when pkexec fails); `pkexec-queued` exit codes 75 and 130; that `beginFlow` may run from `flowChanged` and starts one companion per cookie (handoff `2026-10-06-polkit-dialog-flow-change-guard.md`). In "What is here" add `lib/` modules `keyuse`, `polkit_session`, `pam_waiter`, `notices`, `system_apply` and `tools/key_survey.py`, `tools/pam_trial.py`.

- [ ] **Step 2: CLAUDE.md**

Add: "`/etc/pam.d/polkit-1` carries the root PAM waiter's line directly above `pam_u2f`; change it only through `install.py install --system` / `uninstall --system` (never by hand). Before `omarchy-remove-security-fido2`, run `install.py uninstall --system`; `install.py install --system --check` reports drift. A polkit card can be hidden while the key is busy: look for the `Authorization waiting` notification (`auth-turn list` shows who has the key)."

- [ ] **Step 3: skills/security-keys/SKILL.md**

Add to the rules: a request may wait with no card (the notification and `auth-turn list` say why); a card may show for a moment and then hide; never open the key from a tool (`fido2-token`, `ykman`, a browser's WebAuthn) while an ssh login or a polkit touch prompt is on it: it now cancels that request ("security key taken by …"); `pkexec-queued` may print `waiting: security key in use by …` and exits 130 when the user cancels from the notification; the waiter is root-owned under `/usr/local/lib/omarchy-auth-prompts/`; the ways back (`install.py rollback`, `install.py uninstall --system`, the emergency `sudo` line for the user to type only when pkexec fails); known limits: a connect behind a `ProxyCommand` does not pause the watchdog's grace, and a security key used through `ssh-agent` would look like an outside program.

- [ ] **Step 4: Propose (do not apply) the line for the user's global instructions**

Show the user this addition for `/home/ntw/.claude/CLAUDE.md`, under "Root commands", and apply it only if they say so (it is their file):

```markdown
- `pkexec-queued` exits 130 when the user cancels its wait from the "Authorization waiting"
  notification (nothing ran); 75 still means it gave up waiting.
```

- [ ] **Step 5: In `~/machine-configuration-omarchy-main`**

`yubikey/README.md`: the install table gains `/usr/local/lib/omarchy-auth-prompts/` and the line in `/etc/pam.d/polkit-1` (with `install.py install --system` / `uninstall --system`). `skills/omarchy-main/SKILL.md`, "pkexec with a YubiKey touch": the card may stay hidden while another program has the key; the notification says which; a click cancels.

- [ ] **Step 6: Gate, tests, commit**

```bash
make gate && make test
git add README.md CLAUDE.md skills/security-keys/SKILL.md machines/omarchy-main.md   # + the spec, if its owner agreed
git commit -q -m "C2 docs: hidden cards while the key is busy, notifications, the root waiter

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
cd ~/machine-configuration-omarchy-main && git add yubikey/README.md skills/omarchy-main/SKILL.md && git commit -q -m "auth-prompts C2 installed: root PAM waiter, polkit cards wait for a free key

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

If Task 0 Step 2 was skipped, also `git checkout main -- docs/superpowers/specs/2026-10-06-c2-key-busy-turns-design.md docs/superpowers/specs/2026-10-06-c2-key-busy-turns-review.md docs/superpowers/plans/2026-10-06-c2-key-busy-turns.md` and include them in this commit.

Then finish the branch with superpowers:finishing-a-development-branch: merge `c2-key-busy-turns` into `main` after `c1-ssh-turns` (stage explicitly; the main checkout's uncommitted handoff files stay as they are), remove the worktree, and **ask the user before any push** (both repos; `machines/omarchy-main.md` now lists programs seen using the key). After the merge, re-run `/usr/bin/python3 -I install.py install` from the main checkout so the installed release is the merged commit, and `install.py install --system` (one polkit card) so the root files match it (`--check` says so if not).

---

## Self-review: spec coverage

| Spec section / requirement | Where |
|---|---|
| Goal: no card and no grab until the turn and a free key | Tasks 4 (`ready`), 6 (externals), 10 (companion), 11 (card hidden), 12 (gate), 14 (`pkexec-queued`) |
| Waiting notification, click cancels; what waits and who has the key | Task 7 (`notices`, `events.send/dismiss`, `auth-turn cancel`), 10, 12, 14 |
| Outside programs in the turn list; cards, notifications and `auth-turn list` agree | Task 6 (externals), 14 (`list`), 11 (queue line from the same list) |
| A program taking the key while ours uses it cancels ours | Task 10 (polkit, narrowed), 13 (ssh) |
| Wrong ssh PIN with the tries left | Task 13 (`wrong_pin_check`), 12 (`pin_plug`) |
| Decisions: limits as total waiting time (60 s / 2 min), 1.5 s grace, one toast per request with its place, click to cancel, friendly names, one decider, mid-request narrowed, generic detection, patched Quickshell prerequisite | Tasks 1, 4, 6, 7, 8, 10, 12, 13, 15; Global Constraints |
| Turn list: v1 stays, v2 polkit, `owners`, `checking`, tombstones (≤ 30 s), links (one per pkexec entry, same program), liveness | Task 4; claiming Task 9 |
| External entries `lock`/`open`/`waiting`, short opens ignored, ownership by process tree, other-uid helpers, unlisted helpers | Task 6 (Resolved 1–3) |
| Ready: link's place, polkit never waits for pkexec, pkexec never while polkit lives, externals, count of queued only; no cycle (ruling 3) | Task 4 (one-head `ready`, the B1 and plan-review F1/F2 sequences, the randomized progress test) |
| PAM waiter: exits, loop, dirfd reads and caps, cgroup uid, obey, safety check, fallbacks, PAM adjacency, alarm, root-owned, `-I` | Task 5; installed in 15; tried in 17; live in 18 |
| polkit side: visibility follows PAM, companion per cookie from `beginFlow` and at load, stdin start line, claiming, decide (never hide unless the waiter is installed and running: ruling 2), output lines, notification, cancel order, deadline, mid-request, D-Bus cancel = end, SIGTERM (no tombstone: ruling 4), pruning | Tasks 9, 10, 11 (+ static wiring tests), 18 Step 4 |
| Card: waiting = no window, lock check while active, input guard, no companion = today | Task 11 |
| Gate: terminal line, notification, click cancel by pid and start, limit text | Task 12 |
| `pkexec-queued` terminal line; no turn while a polkit entry lives | Task 14 |
| Watchdog: mid-request, connect pauses the grace, wrong PIN inside the turn with plug identity | Task 13 |
| Scan triggers: inotify on FIDO nodes | Task 2 (`keywatch`), used in 10, 12, 13 |
| Notifications and names: `-p -u critical -r`, `--exec auth-turn cancel --seq --start`, token, dismiss through the shell, wording, one notifier, `events.log`, one name table with JS twins on truncated comms | Tasks 1, 7 |
| Failures table (waiter missing, shell down, companion dies, PAM message while waiting, unreadable scan, notification fails, wrong runtime dir, PAM file edited) | Tasks 5 (fallbacks), 10 (`prune_stale`, errors say `turn`), 11 (companion exit shows the card), 7 (`notify-failed`), 8/15 (`--check`) |
| Upgrade from C1: v1 stays, install refuses while C1 processes run, the waiter reads a stable subset | Tasks 4 (C1 validator test), 15 (`auth_turn_processes`), 5 |
| Install: preconditions (socket, setuid, patched Quickshell installed and running, helper sandbox, one `pam_u2f`, `pam_unix`, our line), root files, dry run, backup (fsync'd), insert, post-conditions, line-removal uninstall, `--check`, `sudo` untouched; ways back without polkit (ruling 1) | Tasks 8, 15, 18 Step 3 |
| Testing: automated list | Tasks 4–17 (each item has a named test); contact sheet Task 16; live pamtester in the helper's sandbox Task 17; live end-to-end Task 18 |
| To measure while planning (passkey autofill, daily openers, start-to-claim) | Task 3 (with decision rules), re-checked in Task 18 Step 12 |
| Out of scope (C3, old tower, upstream, `sudo`) | not touched |

Placeholder scan: every step that changes code carries the code (new files in full, changes as unified diffs against the previous task's tree, produced from a replay on a fresh copy of `723039a` where each task passed `make gate` and `make test`, and applied back from this file to check it); the `<…>` fields left are only in the live tasks' records (`machines/omarchy-main.md`), where the measured values go.

Type consistency: names and signatures in each task's Interfaces block were checked against the replayed code (`KeyBusy`, `Verdict`, `ready`/`holds`/`places`, `wait_turn(verdict=, on_wait=(Verdict, float))`, `register_polkit(agent=, token=, limit=)`, `claim_helpers(state=)`, `current_key`, `Look.busy()/taken()`, `HelperUnit`, `HelperProc.waiter`, `parse_helper_unit(text, prefix)`, `WaitingNotice.update(waited, summary, body)`, `events.dismiss -> bool`, `notices.sweep`, `Session.tick/line/end/fail` with `quiet`, `WaitingNotice.close(wait=)/join`, `tools/in_flight.py`, `read_first_line -> (fields, rest)`, `may_hide(text, local, agent)`, `system_install/system_trial/system_uninstall/system_check`, `EMERGENCY`).
