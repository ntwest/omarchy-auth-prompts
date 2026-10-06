# C2: polkit takes turns, and nothing prompts while another program has the key — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A polkit request or an ssh security-key login shows no card and takes no keyboard grab until it is its turn and no other program is using the security key; while it waits, a critical notification says what waits and who has the key (a click cancels it), programs outside the queue that use the key appear in `auth-turn list`, a program that takes the key while our request uses it cancels that request, and a wrong ssh PIN is reported with the tries left.

**Architecture:** The C1 turn list gains version-2 `polkit` entries (one per request, written by a per-cookie companion process, `auth-turn polkit-session`, that the polkit card starts from `beginFlow`), tombstones, links to `pkexec-queued` entries, and one `ready()` rule every reader uses. A read-only key scan (`keyuse`: `/proc/locks`, fd links, sysfs; an inotify watch on the FIDO nodes triggers it) turns outside key users into `lock`/`open`/`waiting` externals and decides ownership by process tree. A small root PAM waiter (`auth-turn-pam`, `pam_exec` directly above `pam_u2f` in `/etc/pam.d/polkit-1`) only obeys the companion's `state`; any PAM conversation event shows the card at once, so the key can never prompt behind a hidden card. The ssh gate, the watchdog and `pkexec-queued` use the same rule, the same notifier and the same names; `install.py install --system` installs the waiter through one `pkexec-queued`.

**Tech Stack:** Python 3.14 standard library only (ctypes for inotify), run as `/usr/bin/python3 -I`; bash (`pkexec-queued`); QML/JS (Quickshell 0.3.1-1.1, the Omarchy shell plugin `ntw.polkit`); pytest + pytest-xdist; ruff and basedpyright strict; linux-pam 1.7.2 `pam_exec`; polkit 127 (socket-activated helper); systemd 261.

**Spec:** `/mnt/workspace/workspaces/omarchy-auth-prompts/docs/superpowers/specs/2026-10-06-c2-key-busy-turns-design.md` (v2, binding). Review summary: `2026-10-06-c2-key-busy-turns-review.md` in the same folder; full review reports (verified facts, source line references): `/mnt/workspace/workspaces/omarchy-auth-prompts/.superpowers/c2-review/{security,races,feasibility}.md`. C1 plan (format and conventions this plan follows): `docs/superpowers/plans/2026-10-05-c1-ssh-turns.md`.

**Where this runs:** a NEW git worktree, `/mnt/workspace/workspaces/omarchy-auth-prompts-c2`, branch `c2-key-busy-turns`, branched from `c1-ssh-turns` at `723039a` (Task 0). Every command below runs in that worktree's root unless a step says otherwise. The C1 worktree (`omarchy-auth-prompts-c1`) and the main checkout stay untouched.

**How the code in this plan was checked:** every task's code was written and replayed in order in a scratch copy of `723039a`; after each task `make gate` and `make test` passed with the counts given in its last step. The QML was checked with `qmlformat` (syntax) only: it can run only in the live shell (Tasks 17 and 18).

## Global Constraints

- **Worktree** `/mnt/workspace/workspaces/omarchy-auth-prompts-c2`, branch `c2-key-busy-turns` from `723039a` (Task 0). Nothing on the live machine changes until Task 17, which installs the user side with the user present; the root PAM waiter is installed only in Task 18.
- Runtime Python is `/usr/bin/python3 -I`, standard library only; never a bare `python3` (mise shims come first on `PATH`). Python entry points in `bin/` are thin launchers; the logic lives in `lib/`, which the gate covers (`bin/auth-turn-pam` joins ruff's `extend-include`).
- **Test mode** (`lib/settings.py`, unchanged rules from C1): on only when `OMARCHY_AUTH_PROMPTS_TEST=1` and `OMARCHY_AUTH_PROMPTS_RUNTIME` is an absolute path outside `/run/user/`. New in C2: the system files (`settings.file`: the polkit PAM file, pacman's local database, the polkit helper binary, the root that `install --system` writes under) are honoured only through test overrides; with the test flag set and no override they name a path that does not exist. New stubs: `systemctl`, `pkexec-queued`. In test mode only the test's own processes count in any scan (`busy.counts`), and the inotify watch never watches the real `/dev` (`keys.watch_paths`). `tests/conftest.py` clears every new variable before each test.
- **The root waiter reads no environment for paths** (only `PAM_SERVICE`, allowlisted to `polkit-1` and the trial's `auth-turn-trial`); its tests drive it through a `Config` in a child process. Exit 0 appears exactly once in `lib/pam_waiter.py`, in `main()`. SIGALRM keeps its default action (no `signal.signal` call in that file).
- `make gate` (ruff + basedpyright strict, `failOnWarnings`, no `# type: ignore`/`# pyright: ignore`) and `make test` (pytest `-n auto --dist loadgroup`, `node test-model.js` for both cards, `tests/test-pkexec-queued.sh`) pass before every commit. QML changes also pass `/usr/lib/qt6/bin/qmlformat polkit-dialog/PolkitAgent.qml >/dev/null` (a syntax check). QML shows text only as `Text.PlainText`.
- **Values chosen by this plan** (spec values verbatim where the spec gives them):
  - polkit limit 60 s (`polkit_limit`), ssh limit 120 s (C1's `turn_timeout`), both **total waiting time**; `pkexec-queued` keeps C1's 600 s (`PKEXEC_QUEUED_WAIT`).
  - waiting notification after 1.5 s (`notice_grace`); critical, `omarchy-notification-send -p -u critical [-r ID] "<summary>" "<body>" --exec <release>/bin/auth-turn cancel --seq N --start <pid_start>`; summary `"<Authorization|SSH login> waiting · <next in line|2nd in line|…> · auth-xxxx"` (the token `auth-` + 4 hex digits is fixed per entry and is what `omarchy-shell notifications dismiss <token>` matches); results (limit, taken, wrong PIN) through `events.event` at normal urgency.
  - key scan every 0.25 s while waiting or in a turn (`key_scan`), at once on an inotify `IN_OPEN|IN_CLOSE_*` of a FIDO node; the watchdog keeps C1's 0.1 s process poll.
  - helper claim: the companion shows the card if nothing is claimed within 2 s (`claim_wait`); the waiter falls back (runs `pam_u2f`) if no entry lists its helper within 2 s (`Config.claim_wait`, the same number, a constant in the root module).
  - tombstones live until their helpers are dead, at most 30 s (`tombstone_max`); a companion that asked the card to cancel writes `cancelled: true` when the flow ends (stdin EOF), at the latest after 1 s (`cancel_ack`).
  - waiter: poll 0.1 s; safety check at most 2 s; `alarm(deadline - now + 15)` (at least 1, at most 600 s; 90 s before an entry is known); at most 256 names and 4096 bytes per entry.
  - card: hidden while the companion says `waiting`; while it has said nothing yet, hidden for at most 2.5 s (`COMPANION_START_MS`); input guard 400 ms (`INPUT_GUARD_MS`) when the card appears after more than 1 s hidden.
  - patched Quickshell = pacman version in `PATCHED_QUICKSHELL = {"0.3.1-1.1"}`.
  - waiter: `/usr/local/lib/omarchy-auth-prompts/bin/auth-turn-pam`, PAM line `auth      [success=1 default=ignore]  pam_exec.so quiet quiet_log /usr/local/lib/omarchy-auth-prompts/bin/auth-turn-pam` directly above the one `pam_u2f` line.
  - `events.log` kinds added: `polkit-limit`, `polkit-taken`, `ssh-taken`, `ssh-wrong-pin`, `notify-failed`; `ssh-turn-timeout` keeps its name (its summary is now the C2 limit text).
- **Executors never run** `pkexec`, `pkexec-queued` against the real `pkexec`, `sudo`, `systemd-run`, `pamtester`, `ykman`, `fido2-*` against a real device, `ssh` to a real host or with the real `~/.ssh/config`, `omarchy-restart-shell`, `omarchy-shell` (any call), `omarchy-notification-send`, `notify-send`, `install.py` against the real `HOME`, or anything that opens `/dev/hidraw*` — except in Tasks 3, 17 and 18, **with the user present**, each command announced with the prompt it shows, after checking `pgrep -x pkexec` is empty. Root commands use `pkexec-queued`, never `sudo`.
- Commits end with `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>` (the controller names the model per dispatch; this is the default). Stage files explicitly; never `git add -A`.

## Resolved in this plan (where the spec leaves a choice)

1. **Debounce cancels, never starts.** "Opens shorter than one scan are ignored unless they persist to the next scan" applies to cancelling (`Look.taken()`, mid-request); waiting uses what the scan sees now (`Look.busy()`), so a first sighting holds a request back for one more poll instead of letting it start on a busy key.
2. **A tombstone's helper that still holds the flock** (cancelled after `pam_u2f` started) is not "ours": it is a `lock` external named "a cancelled authorization", because the key really is busy. Otherwise listed helpers of live requests and tombstones are ours.
3. **A companion killed without a tombstone** (SIGKILL): readers do not rewrite its entry; it is not live, its helpers are not represented (an unlisted helper for gates, an external if it holds the lock), and its waiter falls back (exit 1), as the spec's Failures table says. Readers prune it once its helpers are gone; the next companion dismisses its toast.
4. The waiter reads `pid`/`pid_start` of a polkit entry too (besides `helpers`, `state`, `cancelled`, `deadline`), to see a dead companion; it ignores every other field.
5. "No companion process of our agent alive after 2 s" is implemented as "no entry lists this helper within 2 s" (the entry is how the companion shows it is alive); "an entry seen and then missing" re-reads once: a readable tombstone skips, anything else runs `pam_u2f`.
6. **When the card may hide:** the companion says `waiting` only if our line sits directly above `pam_u2f`, the `pam_u2f` line has `cue` (so PAM speaks before the key blinks and the card shows), Quickshell is the patched build, and one of the request's helpers is claimed. `install.py --system` refuses a `pam_u2f` line without `cue`.
7. **Helper claiming:** a candidate is a live `polkit-agent-he` of this uid whose unit name (`polkit-agent-helper@<n>-<cookie>-<peer pid>_<pidfd id>-<uid>.service`, systemd 261's form; the short `<n>-<pid>-<uid>` form also parses) names our Quickshell as peer; it is claimed when no entry lists it and `(start ticks, counter)` is above the high-water mark in `turns/.helpers`. Comparing start ticks first survives a restart of the helper socket (its counter starts over).
8. Before its first claim the companion prints nothing (the card waits up to 2.5 s); it prints `turn` at once when the request is ready, claimed or not. If one of its own helpers holds the flock while it says `waiting` (a waiter fallback), it switches to `turn`.
9. **"While our request uses the key"** (polkit mid-request rule) = while one of its helpers holds the flock: the user cannot see a root helper's open fds, only its `/proc/locks` line. For ssh it is the whole watch, from the turn to the release, as the spec says.
10. **Wrong PIN:** "after a PIN answer" = the ssh asked something after its first `ssh-sk-helper` (the PIN between helper #1 and #2); the check needs the gate's `pin_retries` and `pin_plug` and the same plug-in; the notification is normal urgency, and the replug reminder is added when C1's replug memory says three wrong PINs in a row since the plug-in.
11. **`pkexec-queued` waits notify too** (it may run with no terminal, from an agent): the same critical notification after 1.5 s; a click cancels the wait (exit 130, `pkexec` never runs).
12. Limit text when the blocker is a queued request: `"<Authorization|SSH login> cancelled: <its action> kept its turn for 60 s"`; with an outside program it is the spec's `"… cancelled: Brave had your security key for 60 s"`.
13. A polkit request that continues no `pkexec-queued` entry has an empty requester (its label says what it is); links match by the program's base name (`pkexec true` ↔ `Authorize running '/usr/bin/true'`).
14. `auth-turn list --json` keeps `entries` (now by place, v1 and v2), adds `externals`, and `polkit_busy` now means "an unlisted polkit helper".
15. The polkit card gets its own generated `InstallPaths.js` (the companion command and the queue line); the repo copy is empty, so a card loaded from the repo behaves as today.
16. The watchdog writes its terminal line by opening `/proc/<ssh>/fd/2` for that one write (it never holds the terminal or a pipe open).
17. **pamtester trial:** `pamtester` is in the AUR; the user installs it (or the trial is skipped). It runs as root in a transient unit `auth-turn-trial@1-0-0-<uid>.service` against a throwaway PAM service `/etc/pam.d/auth-turn-trial` (polkit-1 plus our line); the waiter accepts that unit name only for that allowlisted service, so the trial exercises the same uid-from-cgroup path as polkit.

## Review Focus

The five input classes or conditions the spec implies but does not spell out, most likely to bite first; each has a test in the task that owns the code.

1. **`pkexec-queued` run without a terminal (an agent) while the key is busy** — the user must still see what waits and be able to stop it: a critical notification after 1.5 s, a click cancels (exit 130, no `pkexec`). Task 14: `tests/test_cli.py::test_wait_notifies_and_a_click_cancels`, `tests/test-pkexec-queued.sh` case 6c.
2. **A second key, or a keyboard's hidraw node, while a request waits** — every FIDO node counts, non-FIDO nodes never do, the inotify watch follows the node set. Task 6: `test_every_fido_node_counts_and_a_keyboard_never_does`; Task 2: `test_ensure_follows_the_node_set`.
3. **Hostile text in a polkit message** (newlines, bidi controls, markup) — cleaned before it is stored, escaped before it is notified. Task 4: `test_hostile_polkit_text_is_cleaned`; Task 7: `test_send_passes_critical_replace_and_click`.
4. **A D-Bus client giving up while its request waits hidden** (`systemctl` after 25 s) — an end, not a limit: the toast goes, nothing is logged or notified. Task 10: `test_a_client_giving_up_while_waiting_ends_silently`.
5. **The wall clock jumping while a request waits** (set back, or forward past the deadline) — no crash, no early cancel when set back, the limit when forward. Task 10: `test_a_clock_jump_never_breaks_the_wait`.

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
| `lib/turns.py` | v1 + v2 entries, tombstones, links, owners/checking, `ready()`, `wait_turn()` with a verdict, cancel requests, helper claiming | 4, 9 |
| `lib/pam_waiter.py`, `bin/auth-turn-pam` | The root PAM waiter (installed root-owned) | 5 |
| `lib/keyuse.py` | Key users (`lock`/`open`/`waiting`), ownership by process tree, externals, unlisted helpers, debounce, helper processes | 6, 9 |
| `lib/busy.py` | `counts()` public; C1's `for_ssh`/`for_pkexec` go | 6, 14 |
| `lib/events.py` | + `record()`, `send()` (id, critical, replace, click), `dismiss()` (by token) | 7 |
| `lib/notices.py` | Wording (waiting, limit, taken, wrong PIN, terminal lines) and `WaitingNotice` | 7 |
| `lib/pam_edit.py` | `/etc/pam.d/polkit-1` as text: preconditions, insert, remove, post-conditions | 8 |
| `lib/system_checks.py` | Patched Quickshell, helper socket/setuid, `may_hide()` | 8 |
| `lib/polkit_session.py` | The companion (`auth-turn polkit-session`) | 10 |
| `polkit-dialog/PolkitAgent.qml`, `InstallPaths.js` | Companion per cookie, visibility follows PAM, hidden while waiting, input guard, lock check while active, queue line | 11 |
| `lib/gate.py` | Ready rule, externals, terminal line, notification, click cancel, owners, C2 limit text, `pin_plug` | 12 |
| `lib/watchdog.py` | Owners, mid-request cancel, connect pauses the grace, wrong-PIN check inside the turn | 13 |
| `lib/auth_turn_cli.py` | `cancel`, `polkit-session`, `wait` (ready rule, notification, 130), `list` (places, externals) | 4, 7, 10, 14 |
| `bin/pkexec-queued` | 130 = cancelled from the notification | 14 |
| `lib/system_apply.py` | The root half of `install --system` (files, PAM edit, trial service) | 15 |
| `install.py` | `install --system [--dry-run|--check|--trial]`, `uninstall --system [--trial]`, polkit `InstallPaths.js` | 11, 15 |
| `tools/contact_sheet.py` | + polkit queue card, C2 notification and terminal text tiles | 16 |
| `tools/pam_trial.py` | The pamtester trial's user half (Task 17) | 17 |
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

### Task 2: inotify scan triggers (`keywatch`), `keys.watch_paths`, the read-only key survey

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

**Files:**
- Modify: `lib/keys.py`
- Create: `lib/keywatch.py`
- Create: `tools/key_survey.py`
- Test (modify): `tests/conftest.py`
- Test (create): `tests/test_key_survey.py`
- Test (modify): `tests/test_keys_args.py`
- Test (create): `tests/test_keywatch.py`

**Interfaces:**
- Consumes: `fido_locks.fido_nodes/parse_locks/openers`, `procs.scan/cgroup`, `settings.test_flag`.
- Produces:
  - `keywatch.KeyWatch(paths: Iterable[str] = ())` with `.ensure(paths)`, `.wait(timeout: float) -> bool` (True at once on an open or close), `.close()`, attributes `.fd: int` (-1 without inotify), `.paths: tuple[str, ...]`, `.watched: int`; a context manager.
  - `keys.watch_paths() -> list[str]` (the FIDO nodes to watch; `[]` while the test flag is set and `fido_locks.DEV_DIR` is the real `/dev`).
  - `tools/key_survey.py`: `look() -> Look`, `Tally`, `survey(minutes)`, `probe(runs)`, CLI `[--minutes N] | --probe [--runs N]`.
  - `tests/conftest.py` `fake` fixture: `fido_locks.LOCKS_PATH = <fake>/proc/locks` (created empty).

- [ ] **Step 1: Write the failing tests**

Modify `tests/conftest.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/tests/conftest.py b/tests/conftest.py
index e738031..81a87b8 100644
--- a/tests/conftest.py
+++ b/tests/conftest.py
@@ -132,5 +132,7 @@ def fake(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakeSystem:
     monkeypatch.setattr(fido_locks, "SYSFS_HIDRAW", str(system.sys_hidraw))
     monkeypatch.setattr(fido_locks, "DEV_DIR", str(system.dev))
     monkeypatch.setattr(fido_locks, "PROC", str(system.proc))
+    monkeypatch.setattr(fido_locks, "LOCKS_PATH", str(system.proc / "locks"))
+    (system.proc / "locks").write_text("")
     monkeypatch.setattr(procs, "PROC", str(system.proc))
     return system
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
```

- [ ] **Step 2: Run them to see them fail**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_keywatch.py tests/test_key_survey.py tests/test_keys_args.py
```

Expected: FAIL — `ModuleNotFoundError: No module named 'keywatch'` and `No module named 'key_survey'`; `AttributeError: module 'keys' has no attribute 'watch_paths'`.

- [ ] **Step 3: Implement**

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
        self.watched: int = 0
        self.ensure(paths)

    def ensure(self, paths: Iterable[str]) -> None:
        """Watch exactly these nodes (a key plugged in or out changes the set)."""
        wanted = tuple(sorted(paths))
        if wanted == self.paths and self.fd >= 0:
            return
        self.close()
        self.paths = wanted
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
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_key_survey.py tests/test_keys_args.py tests/test_keywatch.py
make gate
make test
```

Expected: `make gate` clean; `make test`: `268 passed`, `153 model tests pass`, `77 askpass model tests pass`, `all passed`.

- [ ] **Step 5: Commit**

```bash
git add lib/keys.py lib/keywatch.py tests/conftest.py tests/test_key_survey.py tests/test_keys_args.py tests/test_keywatch.py tools/key_survey.py
git commit -q -m "C2 task 2: inotify scan triggers on FIDO nodes; read-only key survey tool

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

---

### Task 3: measure the openers and the scan cost — LIVE, with the user present (read-only, no key use)

**Files:**
- Modify: `machines/omarchy-main.md` (a "C2 measurements" section)
- Possibly modify (only if Step 6 says so): `lib/settings.py` and `tests/test_settings.py`; the same decision is then applied in Task 5 (`lib/pam_waiter.py`) and Task 11 (`polkit-dialog/PolkitModel.js`), whose files do not exist in that form yet.

**Interfaces:**
- Consumes: `tools/key_survey.py` (Task 2).
- Produces: the measured answers to the spec's "To measure while planning" 1–3, and a decision on `claim_wait` / `COMPANION_START_MS` that Tasks 5, 10 and 11 apply.

Everything here is read-only: the survey reads `/proc`, `/proc/locks` and sysfs and puts an inotify watch on the FIDO node; it opens no device. The user does the browser steps; nothing touches the key (no touch, no PIN). Run it from the worktree, with the user present. Before starting, `pgrep -x pkexec` must print nothing; tell the user that no polkit or ssh prompt will appear in this task.

- [ ] **Step 1: The scan's cost, idle and under load**

```bash
mkdir -p /tmp/claude-1000/c2-measure
pgrep -x pkexec; echo "pkexec running: $?"          # 1 = none: go on
tools/key_survey.py --probe --runs 50 | tee /tmp/claude-1000/c2-measure/probe-idle.json
( make -j test >/dev/null 2>&1 & ) ; sleep 2           # load: the whole test suite on every core
tools/key_survey.py --probe --runs 50 | tee /tmp/claude-1000/c2-measure/probe-load.json
time /usr/bin/python3 -I tools/key_survey.py --probe --runs 1
```

Expected: one JSON line each, `{"runs": 50, "min_ms": …, "median_ms": …, "max_ms": …}`, and the `time` of one cold start plus one scan. A companion claims its helper on its first poll, so (Quickshell spawning the companion) + (Python start) + (one scan) is the helper's start-to-claim time (spec measurement 3). Record the numbers.

- [ ] **Step 2: The inotify watch works on this machine's key**

Say: "the survey starts; it opens nothing". Then:

```bash
timeout 5 tools/key_survey.py --minutes 0.05 | head -2
```

Expected: a first line `{"watching": ["/dev/hidraw2"], "watched": 1}` (the FIDO node of the plugged-in key) and one look. `watched: 0` means the user has no read access on the node (no ACL): record it; the periodic 0.25 s scan then works alone (no code change).

- [ ] **Step 3: The day-to-day survey (spec measurement 2), with the user**

Start it in a terminal the user can see, for about 20 minutes:

```bash
tools/key_survey.py --minutes 20 | tee /tmp/claude-1000/c2-measure/survey.jsonl
```

While it runs, ask the user to do, one at a time, telling you when each starts and ends (note the times):
1. A **WebAuthn prompt in Brave** without touching: open a site's "sign in with a security key" (for example https://webauthn.io, "Authenticate"), leave the browser's security-key window up for ~10 s, then cancel it. Expected: a `brave` opener (`"locked": false`) appears with `"woke": true` and goes away at the cancel.
2. **Conditional WebAuthn (passkey autofill), spec measurement 1:** open a page with passkey autofill (a login page with `autocomplete="webauthn"`, e.g. https://passkeys.io) in Chrome or Brave, click into the user name field, and leave the tab open for 2 minutes without signing in. Then the same in Firefox. Expected (to confirm): no opener while only the tab is open.
3. Bitwarden desktop open and unlocked (master password, no key); Steam running if installed; `fwupdmgr get-devices` once (it asks the fwupd daemon, root, which may probe devices).
4. Nothing for a few minutes (the background).

Stop with Ctrl-C if it has not ended; the last line is `{"summary": {...}, "unattributed_opens": N}`.

- [ ] **Step 4: Read the results**

```bash
grep -c '"woke": true' /tmp/claude-1000/c2-measure/survey.jsonl
tail -1 /tmp/claude-1000/c2-measure/survey.jsonl
```

For each program in `summary`: how often it was seen and its longest stretch. `unattributed_opens` counts inotify wake-ups with no readable user (root's or another uid's openers, e.g. fwupd): those are what the root waiter's safety check (Task 5) exists for.

- [ ] **Step 5: Record them**

Add to `machines/omarchy-main.md` a section:

```markdown
## C2 measurements (2026-10-06, read-only)

- Scan cost (`tools/key_survey.py --probe`, 50 runs): idle median <x> ms (max <y>), under `make -j test` median <x> ms (max <y>); one cold start + scan <t> s. Helper start-to-claim ≈ <sum> against the 2 s claim wait.
- inotify on the FIDO node: watched <1|0>.
- Brave's WebAuthn window: opener `brave`, unlocked, for exactly the window's lifetime (<n> s).
- Passkey autofill: Chrome/Brave <held the key open | did not>, Firefox <held | did not>.
- Bitwarden, Steam, fwupdmgr: <what was seen>; unattributed opens: <N> in <M> min.
```

- [ ] **Step 6: Decide (apply in the later tasks, record here)**

- **A browser holds the key open while only a page is open** (passkey autofill) for more than ~10 s: stop and report to the controller before Task 4. Such a browser would hold back every login and polkit request (its open is `open`, which blocks); the spec has to decide (for example a browser-only grace), this plan does not.
- **Start-to-claim under load** (Step 1: the cold start plus scan time under load) above 1.0 s: raise the claim wait to 3.0 s everywhere it is pinned — `TIMINGS["claim_wait"]` in `lib/settings.py` and its assertion in `tests/test_settings.py::test_new_tools_and_timings_have_defaults` (Task 1), `Config.claim_wait` in `lib/pam_waiter.py` (Task 5), and `COMPANION_START_MS` to 3500 in `polkit-dialog/PolkitModel.js` (Task 11, its `test-model.js` uses the constant). Below 1.0 s: keep 2.0 s / 2500 ms.
- **Unattributed opens** more than about one an hour: note it (each delays a turn by at most the 2 s safety check); no change.
- `watched: 0`: note it; no change.

- [ ] **Step 7: Commit**

```bash
git add machines/omarchy-main.md
git commit -q -m "C2 measurements: key openers on a normal day, scan cost, inotify on the key

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

If Step 6 changed a constant, the change is made and committed in the task that creates that file (Task 1's `settings.py` is already committed: change it here with its test and commit both with this step).

---

### Task 4: the turn list v2: polkit entries, tombstones, links, owners and checking, one ready rule

The heart of C2. `ssh` and `pkexec` entries stay version 1 (C1's validator accepts extra keys, so a
C1 process still running reads them) and gain optional `owners`, `checking`, `pin_plug`, `token`
and `cancel_requested`. `polkit` entries are version 2 (C1 ignores them). A polkit entry lives
while its companion lives; afterwards it is a tombstone (`state: "done"` or `cancelled: true`) that
never blocks anyone and stays until its helpers are dead (at most `tombstone_max`). An ssh entry
whose ssh has ended stays alive while `checking` and an owner lives (the wrong-PIN check inside
the turn, Task 13).

`ready()` is the one rule (review B1): a polkit entry takes its link's place; it never waits for a
`pkexec` entry; a `pkexec` entry never takes its turn while a polkit entry lives; any live entry
holding its turn (`active`, `locked`, `turn`) blocks the others whatever its place; otherwise the
first in place goes when no outside program holds or opens the key (`busy`) and, for ssh and
pkexec, no unlisted polkit helper runs (`helpers`). `wait_turn()` takes that rule as a `verdict`
callback and reports every poll to `on_wait(verdict, waited)`; it returns `"cancelled"` when
`auth-turn cancel` marked the entry.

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
  - Functions: `read_entry(path) -> AnyEntry | None`, `is_tombstone(e: PolkitEntry) -> bool`, `has_turn(e) -> bool`, `place_key(e) -> tuple[int, int]`, `program_of(label: str) -> str | None`, `ready(me, live, busy=(), helpers=()) -> Verdict`, `wait_turn(tl, seq, *, timeout, verdict=ready, poll=None, clock=time.monotonic, sleep=time.sleep, on_wait: Callable[[Verdict, float], None] | None = None) -> Outcome`.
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
    assert ahead_label(turns.ready(s, live)) == "pkexec p5"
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


def test_waiting_externals_are_not_passed_in_and_never_block() -> None:
    """Callers pass only `lock`/`open` users as busy: polite libfido2 waiters queue on the lock."""
    a = ssh(1)
    assert turns.ready(a, [a], busy=[]).ready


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
_PKEXEC_LABEL = re.compile(r"^pkexec\s+(\S+)")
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


def program_of(label: str) -> str | None:
    """The program a pkexec entry ("pkexec /usr/bin/true a") or a polkit request ("Authorize
    running '/usr/bin/true a'") runs, as a base name; None for anything else."""
    m = _PKEXEC_LABEL.match(label) or _POLKIT_LABEL.match(label)
    return Path(m.group(1)).name if m else None


def ready(me: AnyEntry, live: Sequence[AnyEntry], busy: Sequence[KeyBusy] = (),
          helpers: Sequence[KeyBusy] = ()) -> Verdict:
    """Whether `me` may take its turn now, and if not, what it waits for.

    `live`: the live entries (`me` may be among them). `busy`: key users outside the list that
    hold the lock or have the key open. `helpers`: polkit helpers of this user that no entry lists
    (they hold back ssh and pkexec only). A polkit request never waits for a pkexec entry (a pkexec
    reaches the key only through a polkit flow, and Quickshell runs one flow at a time); a pkexec
    entry never takes its turn while a polkit request is live."""
    others = [e for e in live if e["seq"] != me["seq"]]

    def blocks(e: AnyEntry) -> bool:
        return not (me["kind"] == "polkit" and e["kind"] == "pkexec")

    mine = place_key(me)
    ahead = sorted((e for e in others if place_key(e) < mine and blocks(e)), key=place_key)
    place = 1 + len(ahead)
    if me["kind"] == "pkexec":
        polkit = next((e for e in others if e["kind"] == "polkit"), None)
        if polkit is not None:
            return Verdict(ready=False, place=place, ahead=polkit)
    holder = next((e for e in others if has_turn(e) and blocks(e)), None)
    if holder is not None:
        return Verdict(ready=False, place=place, ahead=holder)
    if ahead:
        return Verdict(ready=False, place=place, ahead=ahead[0])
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

Expected: `make gate` clean; `make test`: `305 passed`, `153 model tests pass`, `77 askpass model tests pass`, `all passed`.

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

**Files:**
- Create: `bin/auth-turn-pam`
- Create: `lib/pam_waiter.py`
- Modify: `pyproject.toml`
- Test (create): `tests/test_pam_waiter.py`

**Interfaces:**
- Consumes: `fido_locks` (module-level paths, set from the `Config`).
- Produces (`pam_waiter`): `WAITER`, `WAITER_LINE`, `SERVICES`, `MAX_ENTRIES = 256`, `MAX_BYTES = 4096`; `Refused`; `Config(proc, run_user, pam_dir, service, sys_hidraw, dev, parent, poll=0.1, claim_wait=2.0, safety_max=2.0, first_alarm=90, max_alarm=600, log=True)` and `Config.real()`; `HelperUnit(nr: int, peer: int, uid: int)`; `Seen`; `parse_helper_unit(cgroup_text: str, prefix: str = "polkit-agent-helper") -> HelperUnit | None`; `pam_fields(line) -> tuple[str, str, str, list[str]] | None`; `is_waiter_line(line) -> bool`; `is_u2f_line(line) -> bool`; `waiter_before_u2f(text) -> bool`; `open_turns(cfg, uid) -> int | None`; `read_entries(turns_fd, uid) -> list[Seen]`; `judge(entries, me, proc) -> tuple[Literal["none","wait","turn","skip","release"], Seen | None]`; `safety_check(cfg, uid, skip)`; `decide(cfg) -> bool`; `main(cfg=None) -> NoReturn`. Entry point `bin/auth-turn-pam`.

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
    done = subprocess.run([str(REPO / "bin/auth-turn-pam")], capture_output=True, timeout=10, check=False,
                          env={"PATH": "/usr/bin", "PAM_SERVICE": "polkit-1"})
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


def judge(entries: Sequence[Seen], me: tuple[int, int], proc: str) -> tuple[Verdict, Seen | None]:
    mine = [e for e in entries if any((pid, start) == me for pid, start, _ in e.helpers)]
    if not mine:
        return "none", None
    if len(mine) > 1:
        return "release", None
    e = mine[0]
    if e.cancelled or e.state == "done":
        return "skip", e
    newest = max(e.helpers, key=lambda h: h[2])
    if (newest[0], newest[1]) != me:
        return "skip", e                  # an orphan: a wrong password or identity switch left it
    if _start(proc, e.pid) != e.pid_start:
        return "release", e               # the companion died without a tombstone
    if e.state == "turn":
        return "turn", e
    return "wait", e


def _set_alarm(cfg: Config, deadline: float) -> None:
    seconds = math.ceil(deadline - time.time() + 15)
    signal.alarm(min(cfg.max_alarm, max(1, seconds)))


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

Expected: `make gate` clean; `make test`: `347 passed`, `153 model tests pass`, `77 askpass model tests pass`, `all passed`.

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

**Files:**
- Modify: `lib/busy.py`
- Create: `lib/keyuse.py`
- Test (create): `tests/test_keyuse.py`

**Interfaces:**
- Consumes: `turns.KeyBusy`, `turns.is_tombstone`, `turns.AnyEntry`; `pam_waiter.HelperUnit`, `pam_waiter.parse_helper_unit`; `names.*`; `ssh_args.destination`; `busy.polkit_helpers`; `fido_locks`; `procs.Table`.
- Produces (`keyuse`): `Use = Literal["lock", "open", "waiting"]`; `KeyUser(pid, start, comm, use, helper: HelperUnit | None = None)`; `External(pid, start, comm, use, name, long_name, browser=False)` with `.key_busy() -> KeyBusy` and `.as_json() -> dict[str, object]` (`{"kind": "external", "use", "pid", "comm", "name"}`); `CANCELLED_REQUEST`; `key_users(table, exclude=frozenset()) -> list[KeyUser]`; `listed_helpers(table, entries) -> set[tuple[int, int]]`; `tombstone_helpers(entries)`; `ours(table, entries) -> frozenset[int]`; `externals(table, users, entries, uid) -> list[External]`; `unlisted_helpers(table, entries, uid) -> list[KeyBusy]`; `Debounce()` (callable on a list of `External`); `Look(table, users, externals, steady, unlisted)` with `.busy() -> list[KeyBusy]` and `.taken() -> list[KeyBusy]`; `look(entries, uid, *, debounce=None, exclude=frozenset()) -> Look`. `busy.counts(pid) -> bool`.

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
    assert world.externals() == {70: ("lock", "polkit")}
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
    assert world.externals([orphaned]) == {70: ("lock", "polkit")}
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

Expected: `make gate` clean; `make test`: `360 passed`, `153 model tests pass`, `77 askpass model tests pass`, `all passed`.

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
waiting notification is critical, carries a fixed token in its summary (dismissed with
`omarchy-shell notifications dismiss <token>`), updates in place (`-r <id>`, the id from `-p`),
and a click runs `auth-turn cancel --seq N --start <pid_start>`, which only marks a still-waiting
entry of that very process (`TurnList.request_cancel`); the entry's owner (gate, companion,
`auth-turn wait`) does the cancelling. `events` stays the one notifier: `record()` (log only),
`event()` (C1: log and notify), and the new low-level `send()` and `dismiss()`. All wording lives
in `notices`, including the terminal lines the gate and `pkexec-queued` print.

**Files:**
- Modify: `lib/auth_turn_cli.py`
- Modify: `lib/events.py`
- Create: `lib/notices.py`
- Test (create): `tests/test_notices.py`

**Interfaces:**
- Consumes: `settings.tool("notify"|"omarchy-shell")`, `settings.seconds("notice_grace")`, `textutil`, `turns` types, `TurnList.request_cancel`.
- Produces:
  - `events.record(kind, action, requester, detail="") -> dict[str, str]`; `events.send(summary, body, *, urgency="normal", replace: int | None = None, click: Sequence[str] = ()) -> int | None`; `events.dismiss(token: str) -> None`.
  - `notices`: `WORD`, `REPLUG`, `new_token() -> str`, `ordinal(place) -> str`, `span(seconds) -> str`, `action(entry) -> str`, `describe(entry) -> str`, `blocker(v: Verdict) -> str`, `gate_line(label, v) -> str`, `pkexec_line(v) -> str`, `waiting_summary(entry, place) -> str`, `waiting_body(entry, v) -> str`, `limit_summary(entry, v, waited) -> str`, `taken_summary(entry, name) -> str`, `wrong_pin_summary(retries) -> str`, `WaitingNotice(token, click, *, grace=None, send=events.send, dismiss=events.dismiss)` with `.update(waited, summary, body)` and `.close()`.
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
        self.sent: list[tuple[str, str, str, int | None, list[str]]] = []
        self.dismissed: list[str] = []
        self.ok: bool = True

    def send(self, summary: str, body: str, *, urgency: str = "normal", replace: int | None = None,
             click: Sequence[str] = ()) -> int | None:
        self.sent.append((summary, body, urgency, replace, list(click)))
        return 42 if self.ok else None

    def dismiss(self, token: str) -> None:
        self.dismissed.append(token)


def test_waiting_notice_grace_update_and_close() -> None:
    t = Toasts()
    n = notices.WaitingNotice("auth-7f3a", ["auth-turn", "cancel", "--seq", "4", "--start", "1"], grace=1.5,
                              send=t.send, dismiss=t.dismiss)
    n.update(1.0, "s1", "b1")
    assert t.sent == []                                           # within the grace
    n.update(1.6, "s1", "b1")
    n.update(1.9, "s1", "b1")                                     # unchanged: not re-sent
    n.update(2.5, "s2", "b1")                                     # place changed: in place
    assert [(s, u, r) for s, _, u, r, _ in t.sent] == [("s1", "critical", None), ("s2", "critical", 42)]
    assert t.sent[0][4] == ["auth-turn", "cancel", "--seq", "4", "--start", "1"]
    n.close()
    assert t.dismissed == ["auth-7f3a"]
    n.close()
    assert t.dismissed == ["auth-7f3a"]                           # once


def test_a_turn_within_the_grace_never_posts_or_dismisses() -> None:
    t = Toasts()
    n = notices.WaitingNotice("auth-1", [], grace=1.5, send=t.send, dismiss=t.dismiss)
    n.update(0.5, "s", "b")
    n.close()
    assert (t.sent, t.dismissed) == ([], [])


def test_a_failed_send_is_logged_once(tmp_path: Path) -> None:
    t = Toasts()
    t.ok = False
    n = notices.WaitingNotice("auth-1", [], grace=0, send=t.send, dismiss=t.dismiss)
    n.update(0, "s", "b")
    n.update(1, "s2", "b")
    lines = (tmp_path / "state/events.log").read_text().splitlines()
    assert [json.loads(x)["kind"] for x in lines] == ["notify-failed"]
    n.close()
    assert t.dismissed == []


def stub(tmp_path: Path, name: str, out: str) -> Path:
    log = tmp_path / f"{name}.log"
    script = tmp_path / name
    script.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" >> {log}\nprintf "{out}"\n')
    script.chmod(0o755)
    return log


def test_send_passes_critical_replace_and_click(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log = stub(tmp_path, "notify", "17\\n")
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(tmp_path / "notify"))
    assert events.send("S <b>", "B\x07", urgency="critical", replace=9, click=["auth-turn", "cancel"]) == 17
    assert log.read_text().splitlines() == ["-p", "-u", "critical", "-r", "9", "S <b>", "B", "--exec",
                                            "auth-turn", "cancel"]


def test_send_without_a_stub_or_with_garbage_returns_none(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert events.send("s", "b") is None                          # test mode, no stub: nothing runs
    stub(tmp_path, "notify", "oops")
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_NOTIFY", str(tmp_path / "notify"))
    assert events.send("s", "b") is None


def test_dismiss_by_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log = stub(tmp_path, "shell", "ok")
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SHELL", str(tmp_path / "shell"))
    events.dismiss("auth-7f3a")
    events.dismiss("")
    assert log.read_text().splitlines() == ["notifications", "dismiss", "auth-7f3a"]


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

import contextlib
import datetime
import json
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

import settings
from textutil import clean, markup_escape

if TYPE_CHECKING:
    from collections.abc import Sequence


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
        proc = subprocess.Popen([notify, "-u", urgency, clean(summary, 80), markup_escape(body)],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, start_new_session=True)
        if wait:
            proc.wait(timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        pass


def send(summary: str, body: str, *, urgency: str = "normal", replace: int | None = None,
         click: Sequence[str] = ()) -> int | None:
    """Post one notification, or update toast `replace` in place; its id, or None if it could not
    be sent. `click` is the command a left click runs (as separate words, never a shell string)."""
    notify = settings.tool("notify")
    if notify is None or not Path(notify).exists():
        return None
    argv = [notify, "-p", "-u", urgency]
    if replace is not None:
        argv += ["-r", str(replace)]
    argv += [clean(summary, 120), markup_escape(clean(body, 400))]
    if click:
        argv += ["--exec", *click]
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=5, check=False,
                              stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return None
    out = done.stdout.strip()
    return int(out) if done.returncode == 0 and out.isdigit() else None


def dismiss(token: str) -> None:
    """Take down every toast whose summary contains `token` (the shell's IPC; a sender's
    CloseNotification leaves Omarchy's toast on screen)."""
    shell = settings.tool("omarchy-shell")
    if shell is None or not token or not Path(shell).exists():
        return
    with contextlib.suppress(OSError, subprocess.TimeoutExpired):
        subprocess.run([shell, "notifications", "dismiss", token], capture_output=True, timeout=5,
                       check=False, stdin=subprocess.DEVNULL)
```

Create `lib/notices.py`:

```python
"""Waiting notifications: their wording, and one toast per waiting request.

A toast appears after `notice_grace` seconds of waiting, is critical (no expiry, shown in Do Not
Disturb), carries the entry's fixed token in its summary (so `omarchy-shell notifications dismiss
<token>` finds it whatever the place in line says), updates in place (-r id) when the place or the
blocker changes, and is dismissed at the turn, at the end and at a cancel. A left click runs
`auth-turn cancel --seq N --start <pid_start>`, which cancels only while the entry still waits.
Results (limit, mid-request, wrong PIN) go through events.event at normal urgency.
"""

from __future__ import annotations

import secrets
from typing import TYPE_CHECKING

import events
import settings

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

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


class WaitingNotice:
    """One request's waiting toast."""

    def __init__(self, token: str, click: Sequence[str], *, grace: float | None = None,
                 send: Callable[..., int | None] = events.send,
                 dismiss: Callable[[str], None] = events.dismiss) -> None:
        self.token: str = token
        self.click: list[str] = list(click)
        self.grace: float = settings.seconds("notice_grace") if grace is None else grace
        self.send: Callable[..., int | None] = send
        self.dismiss: Callable[[str], None] = dismiss
        self.id: int | None = None
        self.shown: tuple[str, str] | None = None
        self.failed: bool = False

    def update(self, waited: float, summary: str, body: str) -> None:
        """Called on every poll while waiting; posts once the grace is over, then only on change."""
        if waited < self.grace or (summary, body) == self.shown:
            return
        new = self.send(summary, body, urgency="critical", replace=self.id, click=self.click)
        self.shown = (summary, body)
        if new is None:
            if not self.failed:
                events.record("notify-failed", summary, "", "the waiting notification could not be sent")
            self.failed = True
            return
        self.id = new

    def close(self) -> None:
        """At the turn, the end or a cancel: take the toast down (only if one was posted)."""
        if self.shown is not None and not self.failed:
            self.dismiss(self.token)
        self.shown = None
        self.id = None
```

- [ ] **Step 4: Run the tests and the gate**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_notices.py
make gate
make test
```

Expected: `make gate` clean; `make test`: `377 passed`, `153 model tests pass`, `77 askpass model tests pass`, `all passed`.

- [ ] **Step 5: Commit**

```bash
git add lib/auth_turn_cli.py lib/events.py lib/notices.py tests/test_notices.py
git commit -q -m "C2 task 7: critical waiting notifications with a fixed token, click to cancel; one notifier

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

---

### Task 8: the PAM file as text (`pam_edit`) and the machine checks (`system_checks`)

Pure functions the companion and the installer share. `pam_edit` checks the preconditions (exactly
one `pam_u2f` auth line, with `cue`; a `pam_unix` auth line; our line absent or exactly ours and
directly above `pam_u2f`), inserts our line directly above `pam_u2f`, removes exactly our line
(never a backup restore, which would undo Omarchy's later `sed` edits), and checks the
post-conditions (not empty, `pam_unix` present, our line adjacent, or gone). `system_checks` reads
the installed Quickshell version from pacman's local database (no subprocess), the helper's setuid
bit, the helper socket's state, and decides `may_hide()`: the card may stay hidden only when the
waiter is installed right above `pam_u2f`, `pam_u2f` has `cue`, and Quickshell is the patched build
(otherwise an official update has replaced the queue fix and cards stop hiding).

**Files:**
- Create: `lib/pam_edit.py`
- Create: `lib/system_checks.py`
- Test (create): `tests/test_pam_edit.py`

**Interfaces:**
- Consumes: `pam_waiter.WAITER_LINE/is_u2f_line/is_waiter_line/pam_fields/waiter_before_u2f`; `settings.file`, `settings.tool("systemctl")`.
- Produces:
  - `pam_edit`: `MARK`, `PamState(u2f: int, cue: bool, unix: bool, ours: int, foreign: int, adjacent: bool)`, `analyse(text) -> PamState`, `install_problems(state) -> list[str]`, `insert(text) -> str`, `remove(text) -> str`, `after_install_problems(text) -> list[str]`, `after_remove_problems(text) -> list[str]`.
  - `system_checks`: `PATCHED_QUICKSHELL = frozenset({"0.3.1-1.1"})`, `quickshell_version(local=None) -> str | None`, `quickshell_patched(local=None) -> bool`, `pam_text() -> str`, `helper_setuid() -> bool | None`, `helper_socket_active() -> bool`, `may_hide(text=None, local=None) -> tuple[bool, str]`.

- [ ] **Step 1: Write the failing tests**

Create `tests/test_pam_edit.py`:

```python
"""pam_edit and system_checks: preconditions, insert above pam_u2f, line-only removal, may_hide."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pam_edit
import pytest
import system_checks
from pam_waiter import WAITER_LINE

if TYPE_CHECKING:
    from pathlib import Path

TOWER = ("auth      sufficient pam_u2f.so cue authfile=/etc/fido2/fido2\nauth      required pam_unix.so\n\n"
         "account   required pam_unix.so\npassword  required pam_unix.so\nsession   required pam_unix.so\n")
FINGERPRINT = ("auth      [success=1 default=ignore] pam_exec.so quiet /usr/local/bin/omarchy-hw-clamshell\n"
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


def pacman(tmp_path: Path, version: str) -> Path:
    local = tmp_path / "local"
    (local / f"quickshell-{version}").mkdir(parents=True)
    (local / f"quickshell-{version}" / "desc").write_text("%NAME%\nquickshell\n")
    (local / "quickshell-git-r1-1").mkdir()                     # another package's name
    return local


def test_quickshell_version_from_the_pacman_database(tmp_path: Path) -> None:
    assert system_checks.quickshell_version(pacman(tmp_path, "0.3.1-1.1")) == "0.3.1-1.1"
    assert system_checks.quickshell_patched(tmp_path / "local")
    assert system_checks.quickshell_version(tmp_path / "nothing") is None


def test_quickshell_update_is_not_patched(tmp_path: Path) -> None:
    assert not system_checks.quickshell_patched(pacman(tmp_path, "0.3.2-1"))


def test_may_hide(tmp_path: Path) -> None:
    local = pacman(tmp_path, "0.3.1-1.1")
    installed = pam_edit.insert(TOWER)
    assert system_checks.may_hide(installed, local) == (True, "")
    assert system_checks.may_hide(TOWER, local) == (False, "the PAM waiter is not installed")
    assert system_checks.may_hide(installed.replace(" cue", ""), local) == (False, "pam_u2f has no cue")
    other = tmp_path / "other"
    (other / "quickshell-0.3.2-1").mkdir(parents=True)
    (other / "quickshell-0.3.2-1" / "desc").touch()
    assert system_checks.may_hide(installed, other) == (False, "Quickshell 0.3.2-1 is not the patched build")


def test_may_hide_reads_the_test_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert system_checks.may_hide()[0] is False                  # test mode: no system file is read
    pam = tmp_path / "polkit-1"
    pam.write_text(pam_edit.insert(TOWER))
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_PAM_FILE", str(pam))
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_PACMAN_LOCAL", str(pacman(tmp_path, "0.3.1-1.1")))
    assert system_checks.may_hide() == (True, "")


def test_helper_checks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    helper = tmp_path / "polkit-agent-helper-1"
    helper.touch()
    helper.chmod(0o755)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_POLKIT_HELPER", str(helper))
    assert system_checks.helper_setuid() is False
    helper.chmod(0o4755)
    assert system_checks.helper_setuid() is True
    assert system_checks.helper_socket_active() is False         # no systemctl stub
    ctl = tmp_path / "systemctl"
    ctl.write_text('#!/bin/sh\n[ "$1 $2" = "is-active polkit-agent-helper.socket" ] && echo active\n')
    ctl.chmod(0o755)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_SYSTEMCTL", str(ctl))
    assert system_checks.helper_socket_active() is True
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


@dataclass(frozen=True)
class PamState:
    u2f: int            # active pam_u2f auth lines
    cue: bool           # the pam_u2f line has `cue` (pam_u2f speaks before the key blinks)
    unix: bool          # an active pam_unix auth line
    ours: int           # lines that are exactly ours
    foreign: int        # other active lines naming auth-turn-pam (an edited copy of ours)
    adjacent: bool      # ours directly followed by pam_u2f


def analyse(text: str) -> PamState:
    u2f = [f for line in text.splitlines() if is_u2f_line(line) and (f := pam_fields(line)) is not None]
    active = [line for line in text.splitlines() if pam_fields(line) is not None]
    return PamState(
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
        found.append("our line is there but not directly above pam_u2f")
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
install.py --system may install: the patched Quickshell, the socket-activated helper, the PAM file.
"""

from __future__ import annotations

import re
import stat as stat_mod
import subprocess
from typing import TYPE_CHECKING

import pam_edit
import settings

if TYPE_CHECKING:
    from pathlib import Path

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


def may_hide(text: str | None = None, local: Path | None = None) -> tuple[bool, str]:
    """Whether a polkit card may stay hidden while its request waits: the waiter is installed
    right above pam_u2f, pam_u2f has `cue` (so PAM speaks before the key blinks, and the card
    shows), and Quickshell is the patched build (one flow at a time). The reason when not."""
    state = pam_edit.analyse(pam_text() if text is None else text)
    if not state.adjacent:
        return False, "the PAM waiter is not installed"
    if not state.cue:
        return False, "pam_u2f has no cue"
    if not quickshell_patched(local):
        return False, f"Quickshell {quickshell_version(local) or '?'} is not the patched build"
    return True, ""
```

- [ ] **Step 4: Run the tests and the gate**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_pam_edit.py
make gate
make test
```

Expected: `make gate` clean; `make test`: `391 passed`, `153 model tests pass`, `77 askpass model tests pass`, `all passed`.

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
helpers of its own agent and uid that no entry lists and that are newer than a high-water mark kept
in `turns/.helpers` and advanced under `turns/.lock`. The mark compares `(start ticks, counter)`, so
a helper-socket restart (counter back to 0) does not freeze claiming, and an orphan of an earlier
request (older than the mark) is never adopted (review M1). The newest claimed helper is the
current one; the waiter of an older one skips `pam_u2f` (Task 5).

**Files:**
- Modify: `lib/keyuse.py`
- Modify: `lib/turns.py`
- Test (modify): `tests/test_keyuse.py`
- Test (modify): `tests/test_turns_v2.py`

**Interfaces:**
- Consumes: `turns` (Task 4), `keyuse` (Task 6), `pam_waiter.HelperUnit/parse_helper_unit`, `busy.polkit_helpers`.
- Produces: `TurnList.claim_helpers(seq: int, candidates: Sequence[tuple[int, int, int]]) -> PolkitEntry | None` (candidates are `(pid, start, counter)`; `None` when the entry is gone or a tombstone); `keyuse.HelperProc(pid, start, unit: HelperUnit)`; `keyuse.helper_procs(table, uid) -> list[HelperProc]`.

- [ ] **Step 1: Write the failing tests**

Modify `tests/test_keyuse.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/tests/test_keyuse.py b/tests/test_keyuse.py
index bbbc8c6..97822e5 100644
--- a/tests/test_keyuse.py
+++ b/tests/test_keyuse.py
@@ -177,6 +177,14 @@ def test_no_fido_node_no_scan(fake: FakeSystem, tmp_path: Path) -> None:
     assert keyuse.look([], UID).users == ()
 
 
+def test_helper_procs_carry_their_agent(world: World) -> None:
+    world.proc(70, "polkit-agent-helper-1", uid=0, start=60, cgroup=UNIT.format(nr=41, uid=UID))
+    world.proc(71, "polkit-agent-helper-1", uid=0, start=61, cgroup=UNIT.format(nr=42, uid=1001))
+    world.proc(72, "polkit-agent-helper-1", uid=0, start=62, cgroup="0::/odd")   # counted busy, not claimable
+    [h] = keyuse.helper_procs(procs.scan(), UID)
+    assert (h.pid, h.start, h.unit.nr, h.unit.peer) == (70, 60, 41, 1139633)
+
+
 def test_every_fido_node_counts_and_a_keyboard_never_does(world: World, fake: FakeSystem) -> None:
     second = fake.hidraw("hidraw5", FIDO)                      # a second key plugged in while waiting
     keyboard = fake.hidraw("hidraw0", bytes([0x05, 0x01, 0x09, 0x06]))
```

Modify `tests/test_turns_v2.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/tests/test_turns_v2.py b/tests/test_turns_v2.py
index 4527705..8bddc55 100644
--- a/tests/test_turns_v2.py
+++ b/tests/test_turns_v2.py
@@ -295,6 +295,46 @@ def test_many_concurrent_registrations_with_polkit(tmp_path: Path) -> None:
     assert seqs == list(range(seqs[0], seqs[0] + 5))
 
 
+# ---- helper claiming ------------------------------------------------------------------------
+
+def test_claim_helpers_by_counter_and_high_water_mark(tmp_path: Path) -> None:
+    tl = turns.TurnList(tmp_path / "q")
+    a = polkit(tl)
+    claimed = tl.claim_helpers(a["seq"], [(70, 500, 41)])
+    assert claimed is not None
+    assert claimed["helpers"] == [[70, 500, 41]]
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
+def test_claim_in_connection_order_and_not_for_tombstones(tmp_path: Path) -> None:
+    tl = turns.TurnList(tmp_path / "q")
+    a = polkit(tl)
+    claimed = tl.claim_helpers(a["seq"], [(72, 600, 43), (71, 600, 42)])   # same tick: counter decides
+    assert claimed is not None
+    assert claimed["helpers"] == [[71, 600, 42], [72, 600, 43]]
+    tl.update_polkit(a["seq"], cancelled=True)
+    assert tl.claim_helpers(a["seq"], [(73, 700, 44)]) is None
+    assert tl.claim_helpers(999, [(73, 700, 44)]) is None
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

Expected: FAIL — `AttributeError: 'TurnList' object has no attribute 'claim_helpers'`; `AttributeError: module 'keyuse' has no attribute 'helper_procs'`.

- [ ] **Step 3: Implement**

Modify `lib/keyuse.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/lib/keyuse.py b/lib/keyuse.py
index 48b26c4..23222e1 100644
--- a/lib/keyuse.py
+++ b/lib/keyuse.py
@@ -177,6 +177,23 @@ def unlisted_helpers(table: procs.Table, entries: Sequence[AnyEntry], uid: int)
             for p in busy.polkit_helpers(table, uid) if (p.pid, p.start) not in listed]
 
 
+@dataclass(frozen=True)
+class HelperProc:
+    pid: int
+    start: int
+    unit: HelperUnit
+
+
+def helper_procs(table: procs.Table, uid: int) -> list[HelperProc]:
+    """This user's live polkit helpers with a readable unit name (the agent pid is in it)."""
+    found: list[HelperProc] = []
+    for p in busy.polkit_helpers(table, uid):
+        unit = parse_helper_unit(procs.cgroup(p.pid))
+        if unit is not None and unit.uid == uid:
+            found.append(HelperProc(pid=p.pid, start=p.start, unit=unit))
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
index fa6fe2b..1af646d 100644
--- a/lib/turns.py
+++ b/lib/turns.py
@@ -430,6 +430,36 @@ class TurnList:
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
+    def claim_helpers(self, seq: int, candidates: Sequence[tuple[int, int, int]]) -> PolkitEntry | None:
+        """Add to request `seq` each candidate helper (pid, start, counter) that no entry lists and
+        that is newer than the high-water mark, in connection order; advance the mark. The caller
+        passes only helpers of its own agent and uid. So each helper is claimed by exactly one
+        request, and an orphan of an earlier request is never adopted. None if `seq` is gone."""
+        with self.locked():
+            entry = read_entry(self._path(seq))
+            if entry is None or entry["kind"] != "polkit" or is_tombstone(entry):
+                return None
+            listed = {(h[0], h[1]) for e in self._all() if e["kind"] == "polkit" for h in e["helpers"]}
+            mark = self._mark()
+            new = sorted((c for c in candidates if (c[0], c[1]) not in listed and (c[1], c[2]) > mark),
+                         key=lambda c: (c[1], c[2]))
+            if not new:
+                return entry
+            entry["helpers"] = [*entry["helpers"], *([pid, start, nr] for pid, start, nr in new)]
+            self._write(self.dir / ".helpers", f"{new[-1][1]} {new[-1][2]}")
+            self._write(self._path(seq), json.dumps(entry))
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

Expected: `make gate` clean; `make test`: `395 passed`, `153 model tests pass`, `77 askpass model tests pass`, `all passed`.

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
helpers, decides `waiting`/`turn` with `ready()`, prints one JSON line per change, posts and updates
the waiting notification, cancels at the deadline, applies the narrowed mid-request rule, and ends
on stdin EOF or SIGTERM by leaving a tombstone. The `Session` class holds every decision and is
tested in-process against a fake world; `run()` is the stdin/stdout loop (tested as a program):
it wakes on stdin, on an inotify open of a FIDO node, or every `key_scan` seconds. Any failure
before or while waiting says `turn` (the card shows): a companion never keeps a card hidden by
failing.

**Files:**
- Modify: `lib/auth_turn_cli.py`
- Create: `lib/polkit_session.py`
- Test (create): `tests/test_polkit_session.py`

**Interfaces:**
- Consumes: `turns` (`register_polkit`, `claim_helpers`, `update_polkit`, `live`, `ready`, `is_tombstone`), `keyuse` (`look`, `helper_procs`, `Debounce`, `Look.busy/taken`, `KeyUser`), `notices` (`WaitingNotice`, wording, `new_token`), `events.event`, `system_checks.may_hide`, `keywatch.KeyWatch`, `keys.watch_paths`, `settings.seconds("claim_wait"|"cancel_ack"|"polkit_limit"|"key_scan")`.
- Produces (`polkit_session`): `ENTRY`; `World(helpers: tuple[HelperProc, ...], look: Look)`; `read_world(tl, uid, debounce) -> World`; `Session(tl, entry, *, may_hide: tuple[bool, str], notice, emit: Callable[[dict[str, object]], None], now=time.time, claim_wait=None, cancel_ack=None)` with `.tick(world)`, `.line(text)`, `.end()`, `.go(reason)`, `.cancel(reason, v=None, taker="")`, `.state`, `.finished`, `.seq`; `prune_stale(tl)`; `read_first_line(fd, timeout) -> dict[str, str] | None`; `split_lines(data: bytes) -> tuple[list[str], bytes]`; `run(stdin=0, stdout=1) -> int`. CLI `auth-turn polkit-session`.
- Protocol: stdin `{"cookie", "label", "actionId"}` then `pam` / `cancel` / EOF; stdout `{"state": "waiting"|"turn"|"cancelled"|"done", "place", "blockedBy", "waitedMs", "reason"}` (reasons: `ready`, `pam`, `no helper claimed`, `the key is in use by this request`, a `may_hide` reason, `entry gone`, `limit`, `taken`, `user`, `error: …`, `no start line`, `no entry: …`).

- [ ] **Step 1: Write the failing tests**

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

    def send(self, summary: str, body: str, *, urgency: str = "normal", replace: int | None = None,
             click: Sequence[str] = ()) -> int | None:
        assert urgency == "critical"
        self.sent.append((summary, body, list(click)))
        return 5

    def dismiss(self, token: str) -> None:
        self.dismissed.append(token)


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
              locked: Sequence[tuple[int, int]] = ()) -> ps.World:
        procs_ = tuple(keyuse.HelperProc(pid=p, start=s, unit=pam_waiter.HelperUnit(nr=n, peer=peer, uid=1000))
                       for p, s, n, peer in helpers)
        users = tuple(keyuse.KeyUser(pid=p, start=s, comm="polkit-agent-he", use="lock") for p, s in locked)
        return ps.World(helpers=procs_, look=keyuse.Look(table=procs.Table(), users=users,
                                                         externals=tuple(busy), steady=tuple(busy), unlisted=()))

    def tick(self, after: float = 0.0, *, helpers: Sequence[tuple[int, int, int, int]] = (),
             busy: Sequence[keyuse.External] = (), locked: Sequence[tuple[int, int]] = ()) -> None:
        self.clock.t += after
        self.session.tick(self.world(helpers=helpers, busy=busy, locked=locked))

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
    assert h.out == []                                        # nothing said yet: the card waits a moment


def test_waiting_needs_a_claimed_helper_else_the_turn_after_the_claim_wait(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.tick(busy=[BRAVE])
    h.tick(1.0, busy=[BRAVE])
    assert h.out == []
    h.tick(1.1, busy=[BRAVE])
    assert h.states() == [("turn", "no helper claimed")]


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


def test_program_sigterm_leaves_a_tombstone(tmp_path: Path) -> None:
    child = start()
    assert child.stdin is not None
    child.stdin.write(json.dumps({"cookie": "c1", "label": LABEL}).encode() + b"\n")
    child.stdin.flush()
    read_line(child)
    seq = turns.TurnList().entries()[0]["seq"]
    child.send_signal(signal.SIGTERM)
    assert child.wait(timeout=10) == 0
    e = turns.TurnList().get(seq)
    assert e is None or (e["kind"] == "polkit" and turns.is_tombstone(e))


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


def test_split_lines() -> None:
    assert ps.split_lines(b"pam\ncan") == (["pam"], b"can")
    assert ps.split_lines(b"") == ([], b"")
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
Quickshell, uid ours, newer than the high-water mark), decides `waiting` / `turn` with the one
ready rule, and tells the card. The root waiter only obeys what it writes.

stdin (from the card):  first line  {"cookie": "...", "label": "Authorize running '...'", "actionId": "..."}
                        pam         a PAM conversation event: the card is shown, so this is the turn
                        cancel      the card cancelled the flow (Escape, the lock screen)
                        EOF         the request is over
stdout (to the card), one JSON line per change:
                        {"state": "waiting"|"turn"|"cancelled"|"done", "place": 2,
                         "blockedBy": "Brave (brave, pid 4120)", "waitedMs": 1800, "reason": "..."}

Rules:
- it never hides the card (says "waiting") unless the waiter is installed right above pam_u2f,
  pam_u2f has `cue`, Quickshell is the patched build, and one of the request's helpers is claimed;
  otherwise it says "turn" at once. Before the first claim it says nothing (the card waits a moment);
  with nothing claimed after `claim_wait` it says "turn";
- while waiting: after `notice_grace` a critical notification, updated in place, dismissed at the
  turn, the end or a cancel; a click (auth-turn cancel) cancels;
- at the deadline (`polkit_limit` of total waiting): cancel, notify, log;
- in its turn, while one of its helpers holds the key's flock, an outside program taking the key
  (`lock` or `open`) cancels it; once pam_u2f is over, nothing outside cancels it any more;
- a cancel is asked of the card first ("cancelled" on stdout); `cancelled: true` is written when
  the flow has ended (stdin EOF), or after `cancel_ack` at the latest;
- EOF or SIGTERM: the entry becomes a tombstone (readers prune it once its helpers are gone) and
  the toast goes away. At start, toasts of companions that were killed are dismissed.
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
from turns import PolkitEntry, TurnList, Verdict, is_tombstone, ready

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
    def __init__(self, tl: TurnList, entry: PolkitEntry, *, may_hide: tuple[bool, str],
                 notice: notices.WaitingNotice, emit: Callable[[dict[str, object]], None],
                 now: Callable[[], float] = time.time, claim_wait: float | None = None,
                 cancel_ack: float | None = None) -> None:
        self.tl: TurnList = tl
        self.entry: PolkitEntry = entry
        self.may_hide: tuple[bool, str] = may_hide
        self.notice: notices.WaitingNotice = notice
        self.emit: Callable[[dict[str, object]], None] = emit
        self.now: Callable[[], float] = now
        self.claim_wait: float = settings.seconds("claim_wait") if claim_wait is None else claim_wait
        self.cancel_ack: float = settings.seconds("cancel_ack") if cancel_ack is None else cancel_ack
        self.state: str = "starting"
        self.shown: tuple[str, int, str] | None = None
        self.cancel_at: float | None = None
        self.marked: bool = False
        self.finished: bool = False

    @property
    def seq(self) -> int:
        return self.entry["seq"]

    def _waited(self) -> float:
        return max(0.0, self.now() - self.entry["since"])

    def _say(self, state: str, *, place: int = 0, blocked_by: str = "", reason: str = "") -> None:
        self.emit({"state": state, "place": place, "blockedBy": blocked_by,
                   "waitedMs": round(self._waited() * 1000), "reason": reason})

    def _ours_hold_the_lock(self, world: World) -> bool:
        mine = {(pid, start) for pid, start, _ in self.entry["helpers"]}
        return any(u.use == "lock" and (u.pid, u.start) in mine for u in world.look.users)

    def go(self, reason: str) -> None:
        """The turn: the card shows (the waiter sees state "turn" and runs pam_u2f)."""
        self.state = "turn"
        self.tl.update_polkit(self.seq, state="turn")
        self.notice.close()
        self._say("turn", reason=reason)

    def cancel(self, reason: str, v: Verdict | None = None, taker: str = "") -> None:
        """Ask the card to cancel the flow; `cancelled: true` follows when the flow has ended."""
        if self.state in ("cancelled", "done"):
            return
        self.state = "cancelled"
        self.cancel_at = self.now()
        self.notice.close()
        label, requester = self.entry["label"], self.entry["requester"]
        if reason == "limit" and v is not None:
            events.event("polkit-limit", notices.limit_summary(self.entry, v, self._waited()), label, requester)
        elif reason == "taken":
            events.event("polkit-taken", notices.taken_summary(self.entry, taker), label, requester)
        self._say("cancelled", blocked_by=notices.blocker(v) if v is not None else taker, reason=reason)

    def _mark_cancelled(self) -> None:
        if not self.marked:
            self.marked = True
            self.tl.update_polkit(self.seq, cancelled=True, ended=self.now())

    def tick(self, world: World) -> None:
        if self.finished:
            return
        agent = self.entry["agent"][0]
        found = self.tl.claim_helpers(self.seq, [(h.pid, h.start, h.unit.nr) for h in world.helpers
                                                 if h.unit.peer == agent])
        if found is not None:
            self.entry = found
        if self.state == "cancelled":
            if self.cancel_at is not None and self.now() - self.cancel_at >= self.cancel_ack:
                self._mark_cancelled()
            return
        if self.entry.get("cancel_requested", False):
            self.cancel("user")
            return
        if self.state == "turn":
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
            self.go("ready")
        elif self._ours_hold_the_lock(world):
            self.go("the key is in use by this request")
        elif not self.may_hide[0]:
            self.go(self.may_hide[1])
        elif not self.entry["helpers"]:
            if self._waited() >= self.claim_wait:
                self.go("no helper claimed")
        elif self.now() >= self.entry["deadline"]:
            self.cancel("limit", v)
        else:
            self._wait(v)

    def _wait(self, v: Verdict) -> None:
        blocked = notices.blocker(v)
        if self.shown != ("waiting", v.place, blocked):
            self.state = "waiting"
            self.shown = ("waiting", v.place, blocked)
            self._say("waiting", place=v.place, blocked_by=blocked)
        self.notice.update(self._waited(), notices.waiting_summary(self.entry, v.place),
                           notices.waiting_body(self.entry, v))

    def line(self, text: str) -> None:
        word = text.strip()
        if word == "pam" and self.state in ("starting", "waiting"):
            self.go("pam")
        elif word == "cancel":
            self.cancel("user")

    def end(self) -> None:
        """stdin EOF or SIGTERM: a tombstone, the toast gone. Idempotent."""
        if self.finished:
            return
        self.finished = True
        self.notice.close()
        if self.state == "cancelled":
            self._mark_cancelled()
        else:
            self.tl.update_polkit(self.seq, state="done", ended=self.now())


def prune_stale(tl: TurnList) -> None:
    """Toasts of companions that died without cleaning up (a plugin reload SIGKILLs them)."""
    for e in tl.entries():
        if e["kind"] == "polkit" and not is_tombstone(e) and not procs.alive(e["pid"], e["pid_start"]):
            events.dismiss(e["token"])
    tl.live()


def read_first_line(fd: int, timeout: float) -> dict[str, str] | None:
    deadline = time.monotonic() + timeout
    buf = b""
    while b"\n" not in buf and len(buf) < 8192:
        left = deadline - time.monotonic()
        if left <= 0:
            return None
        ready_fds, _, _ = select.select([fd], [], [], left)
        if not ready_fds:
            return None
        chunk = os.read(fd, 8192)
        if not chunk:
            break
        buf += chunk
    try:
        data: object = json.loads(buf.split(b"\n", 1)[0])
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    fields = {str(k): str(v) for k, v in cast("dict[object, object]", data).items()}
    return fields if fields.get("cookie") and fields.get("label") else None


def split_lines(data: bytes) -> tuple[list[str], bytes]:
    """Complete lines, and what is left of an unfinished one."""
    *complete, rest = data.split(b"\n")
    return [c.decode(errors="replace") for c in complete], rest


def _emitter(out: int) -> Callable[[dict[str, object]], None]:
    def emit(message: dict[str, object]) -> None:
        with contextlib.suppress(OSError):
            os.write(out, (json.dumps(message) + "\n").encode())
    return emit


def _term(signum: int, frame: FrameType | None) -> None:
    raise SystemExit(0)


def run(stdin: int = 0, stdout: int = 1) -> int:
    emit = _emitter(stdout)
    first = read_first_line(stdin, FIRST_LINE_WAIT)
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
    session = Session(tl, entry, may_hide=system_checks.may_hide(),
                      notice=notices.WaitingNotice(token, click), emit=emit)
    uid = os.getuid()
    debounce = keyuse.Debounce()
    watch = KeyWatch()
    pending: bytes = b""
    try:
        while not session.finished:
            session.tick(read_world(tl, uid, debounce))
            watch.ensure(keys.watch_paths())
            fds = [stdin] + ([watch.fd] if watch.fd >= 0 else [])
            readable: list[int] = select.select(fds, [], [], settings.seconds("key_scan"))[0]
            if watch.fd in readable:
                watch.wait(0)
            if stdin in readable:
                chunk = os.read(stdin, 4096)
                if not chunk:
                    break
                lines, pending = split_lines(pending + chunk)
                for text in lines:
                    session.line(text)
    except Exception as e:  # show the card rather than leave it hidden
        if session.state in ("starting", "waiting"):
            with contextlib.suppress(Exception):
                session.go(f"error: {e}")
    finally:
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

- [ ] **Step 4: Run the tests and the gate**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_polkit_session.py
make gate
make test
```

Expected: `make gate` clean; `make test`: `415 passed`, `153 model tests pass`, `77 askpass model tests pass`, `all passed`.

- [ ] **Step 5: Commit**

```bash
git add lib/auth_turn_cli.py lib/polkit_session.py tests/test_polkit_session.py
git commit -q -m "C2 task 10: the polkit companion: claims helpers, decides waiting/turn, limit, mid-request, tombstones

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

---

### Task 11: the polkit card: a companion per cookie, visibility follows PAM, hidden while waiting, input guard

`beginFlow` (which since `723039a` runs once per flow object, on `flowChanged` or
`authenticationRequestStarted`, whichever comes first) starts one companion per cookie, tied to
that flow object and never ended by `flowChanged`: it ends when its own flow completes (stdin EOF),
or when the flow object goes away. At plugin load, a flow that is already active is begun too.
While the companion says `waiting`, `dialogVisible` is false: the `PanelWindow` is unmapped (no
layer, scrim, focus or keyboard grab). **Any PAM conversation event** (`isResponseRequired`,
`inputPrompt`, `supplementaryMessage`, `supplementaryIsError`, `responseVisible`, `failed`,
`authenticationFailed`, or content already there when the flow begins) shows the card at once and
tells the companion (`pam`). A card that appears after more than 1 s hidden ignores keys for
400 ms, then clears its field. The lock-screen check runs while `polkitAgent.isActive`, hidden or
not. A cancel from the companion (limit, mid-request, a notification click) cancels the flow and
closes without flashing a card that was hidden. In its turn the card shows a queue line from
`auth-turn list --json`. Without `InstallPaths.authTurn` (a card loaded from the repo) or with a
companion that dies, the card behaves as today.

The visibility, start line, message parsing, guard and queue rules are pure functions in
`PolkitModel.js`, tested with `node`; the QML only wires them. Check the QML's syntax with
`qmlformat`; it runs for real only in Tasks 17 and 18.

**Files:**
- Modify: `install.py`
- Create: `polkit-dialog/InstallPaths.js`
- Modify: `polkit-dialog/PolkitAgent.qml`
- Modify: `polkit-dialog/PolkitModel.js`
- Test (modify): `polkit-dialog/test-model.js`
- Test (modify): `tests/test_install.py`

**Interfaces:**
- Consumes: `auth-turn polkit-session` (Task 10 protocol), `auth-turn list --json`, Quickshell `AuthFlow` (`cookie`, `message`, `actionId`, `isCompleted`, change signals), `PolkitModel.authorizationLabel`.
- Produces: `PolkitModel.js` `COMPANION_START_MS = 2500`, `INPUT_GUARD_MS = 400`, `companionStartLine(cookie, message, actionId) -> string`, `companionMessage(line) -> object | null`, `cardVisible({previewing, closing, shownBeforeClose, active, pamSeen, companion, startExpired}) -> bool`, `inputGuardMs(hiddenMs) -> number`, `queueEntries(text)`, `nextLine(entries)`, `previewState(p).queue`, `cardMessages({..., queue})`; `polkit-dialog/InstallPaths.js` (`var authTurn = ""`); `install.PLUGIN_GENERATED["ntw.polkit"]["InstallPaths.js"]`. QML: properties `companionState`, `pamSeen`, `companionStartExpired`, `hiddenSinceMs`, `inputGuard`, `shownBeforeClose`, `companions`, `queueText`; functions `startCompanion(flow)`, `currentCompanion()`, `companionSaid(cookie, line)`, `companionExited(cookie)`, `pamEvent()`, `cancelFromCompanion(reason)`, `startClosing()`; component `companionComponent` (`send(word)`, `finish()`, property `said`).

- [ ] **Step 1: Write the failing tests**

Modify `polkit-dialog/test-model.js` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/polkit-dialog/test-model.js b/polkit-dialog/test-model.js
index 6da1c73..60c31ac 100644
--- a/polkit-dialog/test-model.js
+++ b/polkit-dialog/test-model.js
@@ -234,4 +234,33 @@ check(m.friendlyName("fido2-token", 9), "fido2-token", "fido2 tool by its own na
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
+  active: true, pamSeen: false, companion: "", startExpired: false}, o))
+check(vis({}), false, "starting: hidden for a moment")
+check(vis({startExpired: true}), true, "a silent companion: shown")
+check(vis({companion: "waiting"}), false, "waiting: no window")
+check(vis({companion: "waiting", pamSeen: true}), true, "a PAM message while waiting shows the card")
+check(vis({companion: "turn"}), true, "turn: shown")
+check(vis({companion: "none"}), true, "no companion: today's behaviour")
+check(vis({companion: "cancelled"}), false, "cancelled while hidden: never flashes")
+check(vis({active: false}), false, "no request")
+check(vis({closing: true, shownBeforeClose: false}), false, "closing a hidden request: no flash")
+check(vis({closing: true, shownBeforeClose: true, active: false}), true, "closing a shown card: fades as today")
+check(vis({previewing: true, active: false}), true, "preview")
+check(m.inputGuardMs(1500), 400, "guard after a long hidden wait")
+check(m.inputGuardMs(200), 0, "no guard for a card shown at once")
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

- [ ] **Step 2: Run them to see them fail**

```bash
(cd polkit-dialog && node test-model.js)
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_install.py
```

Expected: FAIL — `TypeError: m.companionStartLine is not a function`; `test_polkit_plugin_starts_the_installed_companion` fails (no `InstallPaths.js` in the installed `ntw.polkit`).

- [ ] **Step 3: Implement**

Modify `install.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/install.py b/install.py
index 429401c..0a4378f 100755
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
index 86d3210..a5f1c20 100644
--- a/polkit-dialog/PolkitAgent.qml
+++ b/polkit-dialog/PolkitAgent.qml
@@ -6,6 +6,7 @@ import Quickshell.Wayland
 import qs.Commons
 import qs.Ui
 import "PolkitModel.js" as PolkitModel
+import "InstallPaths.js" as InstallPaths
 
 Item {
   id: root
@@ -65,7 +66,21 @@ Item {
   property bool previewing: false
   property var previewOpts: PolkitModel.previewOptions({})
   property var previewSaved: ({})
-  readonly property bool dialogVisible: polkitAgent.isActive || closing || previewing
+  // C2: each request has a companion (auth-turn polkit-session, one per cookie) that decides whether
+  // its card is up. While it says "waiting" there is no window at all: no layer, scrim, focus or
+  // keyboard grab. Any PAM conversation event shows the card at once, whatever the companion says
+  // (PolkitModel.cardVisible): PAM speaks only after the root waiter let pam_u2f run or skipped it.
+  property string companionState: ""
+  property bool pamSeen: false
+  property bool companionStartExpired: false
+  property real hiddenSinceMs: 0
+  property bool inputGuard: false
+  property bool shownBeforeClose: false
+  property var companions: ({})
+  property string queueText: ""
+  readonly property bool dialogVisible: PolkitModel.cardVisible({previewing: previewing, closing: closing,
+    shownBeforeClose: shownBeforeClose, active: polkitAgent.isActive, pamSeen: pamSeen,
+    companion: companionState, startExpired: companionStartExpired})
   // We show one method at a time. Fingerprint owns the dialog while PAM is
   // waiting on the reader (lid open, sensor enrolled); the moment PAM asks for
   // a password — including immediately when the lid is shut and the clamshell
@@ -154,7 +169,8 @@ Item {
   readonly property int inputCardWidth: Math.min(Style.space(460), panel.width - Style.gapsOut * 2)
   readonly property int cardWidth: waitingMode ? cardHeight : inputCardWidth
   readonly property var messages: PolkitModel.cardMessages({status: statusText, showStatus: showStatusText,
-                                                            note: passwordNote, showNote: showPasswordNote})
+                                                            note: passwordNote, showNote: showPasswordNote,
+                                                            queue: queueText})
 
   function linear(c) {
     return c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4)
@@ -202,6 +218,7 @@ Item {
     securityKeyOtherHolder = ""
     securityKeyInUseBy = ""
     securityKeyRiskyOpener = ""
+    queueText = ""
     passwordInput.text = ""
   }
 
@@ -265,6 +282,7 @@ Item {
     securityKeyOrphanSeen = st.orphanLabel !== ""
     cancelledLabel = st.orphanLabel
     errorFlash = st.failed
+    queueText = st.queue
     previewing = true
     Qt.callLater(refocus)
     return "ok"
@@ -319,11 +337,184 @@ Item {
     passwordInput.text = ""
     refreshLidState()
     requestStartedMs = Date.now()
+    pamSeen = false
+    inputGuard = false
+    companionStartExpired = false
+    hiddenSinceMs = Date.now()
+    var companion = startCompanion(polkitAgent.flow)
+    companionState = companion ? companion.said : "none"
+    companionStartTimer.restart()
     refreshSecurityKeyDevices()
     syncFromFlow()
+    // Quickshell starts PAM before QML hears of the request: it may have spoken already.
+    if (currentSupplementary !== "" || currentPrompt !== "" || responseRequired) pamEvent()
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
+  // A card that appears after a hidden wait ignores keys for a moment, then clears its field, so
+  // typing meant for another window never lands in it.
+  onDialogVisibleChanged: {
+    if (!dialogVisible || previewing || closing || !polkitAgent.isActive) return
+    var guard = PolkitModel.inputGuardMs(Date.now() - hiddenSinceMs)
+    if (guard > 0) {
+      inputGuard = true
+      inputGuardTimer.interval = guard
+      inputGuardTimer.restart()
+    }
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
+  Timer {
+    id: companionStartTimer
+    interval: PolkitModel.COMPANION_START_MS
+    repeat: false
+    onTriggered: root.companionStartExpired = true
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
+      property var pending: []
+
+      function send(word) {
+        if (ended) return
+        if (proc.running) proc.write(word + "\n")
+        else pending = pending.concat([word])
+      }
+
+      function finish() {
+        if (ended) return
+        ended = true
+        proc.stdinEnabled = false   // EOF: the request is over
+      }
+
+      Process {
+        id: proc
+        command: [InstallPaths.authTurn, "polkit-session"]
+        stdinEnabled: true
+        stdout: SplitParser {
+          onRead: function(data) { root.companionSaid(companion.cookie, data) }
+        }
+        onStarted: {
+          write(companion.startLine)
+          for (var i = 0; i < companion.pending.length; i++) write(companion.pending[i] + "\n")
+          companion.pending = []
+          if (companion.ended) stdinEnabled = false
+        }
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
+      Component.onCompleted: proc.running = true
+    }
+  }
+
   // Switching between the waiting icon and the field hides the item that had
   // focus (e.g. "Wrong" clears back to the key icon while PAM waits again), so
   // move focus explicitly or Escape stops reaching keyCatcher.
@@ -338,7 +529,7 @@ Item {
   }
 
   function submitResponse() {
-    if (previewing) return
+    if (previewing || inputGuard) return
     var flow = polkitAgent.flow
     if (!flow || !flow.isResponseRequired) return
     pinSubmitted = pinRequested
@@ -359,7 +550,7 @@ Item {
   }
 
   function blockWhileLocked() {
-    if (previewing || closing || !dialogVisible) return
+    if (previewing || closing || !polkitAgent.isActive) return
     var label = authorizationLabel(currentMessage)
     console.log("omarchy polkit: request cancelled while the session is locked: " + label)
     blockedWhileLocked = blockedWhileLocked.concat([label])
@@ -396,9 +587,10 @@ Item {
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
@@ -461,9 +653,10 @@ Item {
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
@@ -479,7 +672,7 @@ Item {
     interval: 500
     repeat: true
     triggeredOnStart: true
-    running: root.dialogVisible && !root.closing && !root.previewing
+    running: polkitAgent.isActive && !root.closing && !root.previewing
     onTriggered: if (!sessionLockProc.running) sessionLockProc.running = true
   }
 
@@ -652,6 +845,26 @@ Item {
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
@@ -675,30 +888,33 @@ Item {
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
 
@@ -755,6 +971,10 @@ Item {
 
         Keys.priority: Keys.BeforeItem
         Keys.onPressed: function(event) {
+          if (root.inputGuard) {
+            event.accepted = true
+            return
+          }
           if (event.key === Qt.Key_Escape) {
             root.cancelRequest()
             event.accepted = true
@@ -831,10 +1051,14 @@ Item {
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
index 8639b4d..7d9c744 100644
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
 
@@ -348,9 +349,73 @@ function cardMessages(o) {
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
+var COMPANION_START_MS = 2500     // silent companion: show the card after this long
+var INPUT_GUARD_AFTER_MS = 1000   // a card shown after a longer hidden wait ...
+var INPUT_GUARD_MS = 400          // ... ignores keys this long, then clears the field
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
+// companion: not installed, failed), or the last state it said.
+function cardVisible(o) {
+  if (o.previewing) return true
+  if (o.closing) return !!o.shownBeforeClose
+  if (!o.active) return false
+  if (o.pamSeen) return true
+  if (o.companion === "none" || o.companion === "turn" || o.companion === "done") return true
+  if (o.companion === "") return !!o.startExpired
+  return false   // waiting; cancelled (the card is cancelling the flow)
+}
+
+// Keys to ignore when the card appears after a hidden wait, so typing meant for another window
+// never lands in it.
+function inputGuardMs(hiddenMs) {
+  return Number(hiddenMs) > INPUT_GUARD_AFTER_MS ? INPUT_GUARD_MS : 0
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
@@ -378,6 +443,14 @@ function friendlyName(comm, pid) {
 
 if (typeof module !== "undefined") {
   module.exports = {
+    COMPANION_START_MS: COMPANION_START_MS,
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
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_install.py
make gate
make test
```

Also run `/usr/lib/qt6/bin/qmlformat polkit-dialog/PolkitAgent.qml >/dev/null && echo syntax-ok` (expect `syntax-ok`).

Expected: `make gate` clean; `make test`: `416 passed`, `176 model tests pass`, `77 askpass model tests pass`, `all passed`.

- [ ] **Step 5: Commit**

```bash
git add install.py polkit-dialog/InstallPaths.js polkit-dialog/PolkitAgent.qml polkit-dialog/PolkitModel.js polkit-dialog/test-model.js tests/test_install.py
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
`pin_retries` for the wrong-PIN check. An inotify open of a FIDO node ends a poll's sleep early.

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
index 97b4c2d..5d0eeb1 100644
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
+    assert args[:3] == ["-p", "-u", "critical"]
+    summary = args[3]
+    assert summary.startswith("SSH login waiting · next in line · auth-")
+    token = summary.rsplit(" · ", 1)[1]
+    assert args[4].startswith("SSH login to root@office-tower-omarchy — your security key is in use by Brave.")
+    assert args[5:7] == ["--exec", str(gate.ENTRY)]
+    assert args[7:] == ["cancel", "--seq", args[9], "--start", "777"]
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

Expected: FAIL — `test_timeout_stops_the_login_and_names_the_program` (no `waits: security key in use by Brave` line: C1's gate does not scan the key), `test_records_owner_token_and_plug` (no `owners`), and the notification and click tests.

- [ ] **Step 3: Implement**

Modify `lib/gate.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/lib/gate.py b/lib/gate.py
index bf7de5c..2c3b063 100644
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
 
@@ -109,6 +116,43 @@ def _log(seq: int, ssh: procs.Proc, label: str) -> None:
             fh.write(f"register {seq} {ssh.pid} {label}\n")
 
 
+def _wait(tl: TurnList, seq: int, ssh: procs.Proc, label: str, token: str,
+          turn_timeout: float) -> tuple[str, Verdict | None]:
+    """Wait for the turn; the terminal line, the notification, and the last verdict for the limit."""
+    uid = os.getuid()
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
@@ -126,36 +170,32 @@ def _gate(fallback_label: str, tl: TurnList, turn_timeout: float) -> None:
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

Expected: `make gate` clean; `make test`: `421 passed`, `176 model tests pass`, `77 askpass model tests pass`, `all passed`.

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
so a slow tailnet wake-up does not release the turn before the key is used (review m4). When the
ssh ends after a prompt that followed its first helper (the PIN), the entry stays alive with
`checking: true` while the watchdog reads the tries again; for the same plug-in as the gate's
reading, a drop is reported (`Wrong PIN for your security key: 7 tries left`, plus the replug
reminder after three wrong PINs in a row). Then the entry is removed as before.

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
index 894a216..143cbe8 100644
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
@@ -246,3 +254,136 @@ def test_a_signalled_watchdog_removes_the_entry(monkeypatch: pytest.MonkeyPatch,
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
```

- [ ] **Step 2: Run them to see them fail**

```bash
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_watchdog.py
```

Expected: FAIL — `TypeError: Observation.__init__() got an unexpected keyword argument 'connecting'`, `AttributeError: module 'watchdog' has no attribute 'tell'` / `wrong_pin_check`, `TypeError: run() got an unexpected keyword argument 'taken'`.

- [ ] **Step 3: Implement**

Modify `lib/watchdog.py` (a unified diff against the previous task's tree; `git apply` takes it as is):

```diff
diff --git a/lib/watchdog.py b/lib/watchdog.py
index 0504471..892788b 100644
--- a/lib/watchdog.py
+++ b/lib/watchdog.py
@@ -7,9 +7,21 @@ reads its terminal (wchan n_tty_read or wait_woken), or has a child that is neit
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
+- when the ssh ends after a PIN was asked (a prompt after the first helper), the entry stays
+  alive with `checking` while the watchdog reads the tries again (fido2-token -I); only for the
+  same plug-in as the gate's reading, a drop is reported with the tries left (and the replug
+  reminder after three wrong PINs in a row). Then the turn is released.
 """
 
 from __future__ import annotations
@@ -22,16 +34,20 @@ from dataclasses import dataclass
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
@@ -62,6 +78,7 @@ class Observation:
     ssh_alive: bool
     helpers: tuple[int, ...]
     prompt_open: bool
+    connecting: bool = False
 
 
 @dataclass
@@ -72,6 +89,7 @@ class WatchState:
     idle_run: float = 0.0
     key_time: float = 0.0
     helper_seen: bool = False
+    asked_after_helper: bool = False   # a prompt after the first helper: a PIN
 
 
 def decide(state: WatchState, obs: Observation, now: float, t: Timings) -> Action:
@@ -86,8 +104,10 @@ def decide(state: WatchState, obs: Observation, now: float, t: Timings) -> Actio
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
@@ -133,7 +153,9 @@ def observe(table: procs.Table, ssh_pid: int, ssh_start: int) -> Observation:
         return Observation(ssh_alive=False, helpers=(), prompt_open=False)
     helpers = tuple(sorted(pid for pid in table.descendants(ssh_pid)
                            if (q := table.live(pid)) is not None and q.comm == SK_HELPER))
-    return Observation(ssh_alive=True, helpers=helpers, prompt_open=prompt_open(table, ssh_pid))
+    asks = prompt_open(table, ssh_pid)
+    connecting = not helpers and not asks and procs.connecting(ssh_pid)
+    return Observation(ssh_alive=True, helpers=helpers, prompt_open=asks, connecting=connecting)
 
 
 def _kill(table: procs.Table, pids: list[int], sleep: Callable[[float], None]) -> None:
@@ -146,6 +168,36 @@ def _kill(table: procs.Table, pids: list[int], sleep: Callable[[float], None]) -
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
+    tl.update(seq, checking=True)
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
 
@@ -161,27 +213,58 @@ def _exit_on_signals() -> dict[signal.Signals, _Handler]:
 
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
         while True:
             table = procs.scan()
             obs = observe(table, ssh_pid, ssh_start)
             action = decide(state, obs, clock(), t)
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
+            elif not obs.ssh_alive and state.asked_after_helper:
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

Expected: `make gate` clean; `make test`: `427 passed`, `176 model tests pass`, `77 askpass model tests pass`, `all passed`.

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
`busy.for_ssh`/`for_pkexec` go: nothing uses them any more.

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
    assert args[:4] == ["-p", "-u", "critical", args[3]]
    assert args[3].startswith("Authorization waiting · 2nd in line · auth-")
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

Expected: FAIL — `KeyError: 'externals'`, the list format test, `test_wait_names_the_polkit_request_it_waits_for` (C1's wait ignores polkit entries), `test_wait_notifies_and_a_click_cancels`; the shell test fails `pkexec waits while a polkit request is live` and `a cancelled wait exits 130`.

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
index f910fad..94a37a7 100644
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
+from turns import AnyEntry, TurnList, Verdict, place_key, ready, wait_turn
 
-KEY_LOGIN = KeyBusy("a security-key login", "a security-key login")
+USE_TEXT = {"lock": "holds the key", "open": "has the key open, not queued", "waiting": "waiting for the key"}
 
 
 def _parser() -> argparse.ArgumentParser:
@@ -84,25 +84,44 @@ def self_test() -> int:
 
 
 def _wait(tl: TurnList, seq: int, timeout: float) -> int:
+    """pkexec-queued's turn: never while a polkit request is live (Quickshell runs one flow at a
+    time), never while an outside program has the key. The terminal says why; after
+    `notice_grace` a critical notification does too (pkexec-queued may run without a terminal),
+    and a click on it cancels: 130, and pkexec never runs."""
     uid = os.getuid()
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
@@ -111,6 +130,24 @@ def _wait(tl: TurnList, seq: int, timeout: float) -> int:
     return 75
 
 
+def list_turns(tl: TurnList, *, as_json: bool) -> int:
+    """The queue by place, and the programs outside it that use the key (computed now, never stored)."""
+    entries = sorted(tl.snapshot(), key=place_key)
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
@@ -145,13 +182,6 @@ def main(argv: list[str]) -> int:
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

Expected: `make gate` clean; `make test`: `430 passed`, `176 model tests pass`, `77 askpass model tests pass`, `all passed` (the shell test prints `ok` for 6b and 6c).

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
`lib/pam_waiter.py`, `lib/fido_locks.py`, byte-compiled), then our line directly above `pam_u2f`
after re-checking the preconditions as root, a backup, a check of the new text before writing it
and a check of the written file (put the backup back if wrong). Before that, as the user,
`install.py` refuses unless: the active release has the companion and the waiter, the helper socket
is active and the helper not setuid, Quickshell is the patched build, the PAM file passes
`install_problems`, and no `auth-turn` gate, watchdog or wait runs (a C1 one would ignore polkit
entries); it prints the dry run (the PAM diff and the files). `--check` reports drift (files
against the release, root-owned and not writable by others; the PAM line with `cue`; Quickshell).
`uninstall --system` removes exactly our line, then the files. `--trial` installs the files and the
throwaway service `/etc/pam.d/auth-turn-trial` for Task 17; `uninstall --system --trial` removes it
(and the files, unless `polkit-1` uses them). Tests run the root step through a `pkexec-queued` stub
under a fake root (`--root`, refused when run as root).

**Files:**
- Modify: `install.py`
- Create: `lib/system_apply.py`
- Test (create): `tests/test_install_system.py`

**Interfaces:**
- Consumes: `pam_edit`, `system_checks`, `settings.tool("pkexec-queued"|"systemctl")`, `settings.file("system-root"|"pam-polkit"|...)`, `busy.counts`, `procs`, `install.Layout/load_manifest`.
- Produces: `lib/system_apply.py` (`TARGET`, `PAM`, `TRIAL`, `FILES`, `install_files(release, root, as_root)`, `edit_pam(root, change, problems, out) -> bool`, `main(argv) -> int` with actions `install --release DIR`, `uninstall`, `trial --release DIR`, `trial-remove`, `--root DIR` for tests); `install.py`: `SYSTEM_TARGET`, `SYSTEM_FILES`, `auth_turn_processes() -> list[str]`, `active_release(lay) -> Path | None`, `system_problems(lay) -> list[str]`, `system_trial(*, home=None, out=print)`, `system_install(*, home=None, dry_run=False, out=print)`, `system_uninstall(*, home=None, trial=False, out=print)`, `system_check(*, home=None, out=print) -> int`; CLI `install --system [--dry-run | --check | --trial]`, `uninstall --system [--trial]`; `bin/auth-turn-pam` in `RELEASE_FILES`.

- [ ] **Step 1: Write the failing tests**

Create `tests/test_install_system.py`:

```python
"""install.py --system in a fake root: preconditions, dry run, the root step, check, uninstall.

The root step runs through a pkexec-queued stub that just runs the command (as the user), with
`--root` pointing /etc and /usr/local into the test's directory. Nothing touches the real PAM file.
"""

from __future__ import annotations

import os
import subprocess
from typing import TYPE_CHECKING

import pam_edit
import pytest
import system_apply
from pam_waiter import WAITER_LINE

import install

if TYPE_CHECKING:
    from collections.abc import Iterator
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
        self.root: Path = tmp_path / "sysroot"
        self.pam: Path = self.root / "etc/pam.d/polkit-1"
        self.pam.parent.mkdir(parents=True)
        self.pam.write_text(TOWER)
        self.pacman: Path = tmp_path / "pacman"
        self.quickshell("0.3.1-1.1")
        self.helper: Path = tmp_path / "polkit-agent-helper-1"
        self.helper.write_text("")
        self.helper.chmod(0o755)
        ctl = tmp_path / "systemctl"
        self.socket: Path = tmp_path / "socket-state"
        self.socket.write_text("active\n")
        ctl.write_text(f"#!/bin/sh\ncat {self.socket}\n")
        ctl.chmod(0o755)
        pq = tmp_path / "pkexec-queued"
        pq.write_text('#!/bin/sh\nexec "$@"\n')
        pq.chmod(0o755)
        for var, value in (("OMARCHY_AUTH_PROMPTS_PAM_FILE", self.pam), ("OMARCHY_AUTH_PROMPTS_SYSTEM_ROOT", self.root),
                           ("OMARCHY_AUTH_PROMPTS_PACMAN_LOCAL", self.pacman),
                           ("OMARCHY_AUTH_PROMPTS_POLKIT_HELPER", self.helper),
                           ("OMARCHY_AUTH_PROMPTS_SYSTEMCTL", ctl), ("OMARCHY_AUTH_PROMPTS_PKEXEC_QUEUED", pq)):
            monkeypatch.setenv(var, str(value))
        self.home: Path = tmp_path / "home"

    def quickshell(self, version: str) -> None:
        for d in self.pacman.glob("quickshell-*"):
            for f in d.iterdir():
                f.unlink()
            d.rmdir()
        (self.pacman / f"quickshell-{version}").mkdir(parents=True)
        (self.pacman / f"quickshell-{version}" / "desc").write_text("%NAME%\nquickshell\n")

    @property
    def target(self) -> Path:
        return self.root / "usr/local/lib/omarchy-auth-prompts"


@pytest.fixture
def system(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Sys:
    return Sys(tmp_path, monkeypatch)


@pytest.fixture
def user_side(system: Sys) -> Sys:
    install.install("t1", home=system.home, out=Out())
    return system


def test_refuses_without_the_user_side(system: Sys) -> None:
    with pytest.raises(install.InstallError, match="install the user side first"):
        install.system_install(home=system.home, out=Out())


@pytest.mark.parametrize(("damage", "message"), [
    ("quickshell", "is not the patched build"),
    ("setuid", "the polkit helper is setuid"),
    ("socket", "polkit-agent-helper.socket is not active"),
    ("two-u2f", "expected exactly one pam_u2f auth line, found 2"),
    ("no-cue", "has no `cue`"),
])
def test_preconditions(user_side: Sys, damage: str, message: str) -> None:
    if damage == "quickshell":
        user_side.quickshell("0.3.2-1")
    elif damage == "setuid":
        user_side.helper.chmod(0o4755)
    elif damage == "socket":
        user_side.socket.write_text("inactive\n")
    elif damage == "two-u2f":
        user_side.pam.write_text("auth sufficient pam_u2f.so cue\n" + TOWER)
    else:
        user_side.pam.write_text(TOWER.replace(" cue", ""))
    with pytest.raises(install.InstallError, match=message):
        install.system_install(home=user_side.home, out=Out())
    assert not user_side.target.exists()


@pytest.fixture
def c1_gate(tmp_path: Path) -> Iterator[None]:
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


@pytest.mark.usefixtures("c1_gate")
def test_refuses_while_an_auth_turn_wait_runs(user_side: Sys) -> None:
    with pytest.raises(install.InstallError, match="finish these first"):
        install.system_install(home=user_side.home, out=Out())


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
    assert list(user_side.pam.parent.glob("polkit-1.bak-omarchy-auth-prompts-*"))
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
index 0a4378f..4f8219f 100755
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
@@ -833,6 +850,149 @@ def status(*, home: Path | None = None) -> dict[str, object]:
             "ssh_config": rec["path"] if rec else None}
 
 
+# ---- C2: the root PAM waiter (--system) ------------------------------------------------------
+
+SYSTEM_TARGET = "usr/local/lib/omarchy-auth-prompts"
+# installed path under SYSTEM_TARGET -> release path (system_apply.FILES says the same)
+SYSTEM_FILES = {"bin/auth-turn-pam": "bin/auth-turn-pam", "lib/pam_waiter.py": "lib/pam_waiter.py",
+                "lib/fido_locks.py": "polkit-dialog/fido_locks.py"}
+C1_SUBCOMMANDS = frozenset({"ssh-gate", "watchdog", "wait"})
+
+
+def auth_turn_processes() -> list[str]:
+    """Running auth-turn gates, watchdogs and waits: a C1 one ignores polkit entries (in test mode
+    only the test's own processes count)."""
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
+def active_release(lay: Layout) -> Path | None:
+    m = load_manifest(lay)
+    if m is None or not m["current"]:
+        return None
+    release = lay.releases / m["current"]
+    return release if release.is_dir() else None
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
+    if not system_checks.quickshell_patched():
+        found.append(f"Quickshell {system_checks.quickshell_version() or '?'} is not the patched build "
+                     f"({', '.join(sorted(system_checks.PATCHED_QUICKSHELL))})")
+    found += [f"/etc/pam.d/polkit-1: {p}" for p in pam_edit.install_problems(pam_edit.analyse(system_checks.pam_text()))]
+    running = auth_turn_processes()
+    if running:
+        found.append(f"finish these first (an older auth-turn ignores polkit requests): {', '.join(running)}")
+    return found
+
+
+def _root_step(release: Path, args: list[str], out: Callable[[str], None]) -> None:
+    """Run the release's system_apply.py as root (one pkexec-queued), never a working tree's."""
+    tool = settings.tool("pkexec-queued")
+    if tool is None:
+        raise InstallError("test mode needs a pkexec-queued stub")
+    root = settings.file("system-root")
+    extra = [] if root == Path("/") else ["--root", str(root)]
+    applier = release / "lib/system_apply.py"
+    out("A polkit prompt for pkexec appears now (/usr/bin/python3 ... system_apply.py): approve it "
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
+    _root_step(release, ["trial", "--release", str(release)], out)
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
+    if dry_run:
+        return
+    _root_step(release, ["install", "--release", str(release)], out)
+    if system_check(home=home, out=out) != 0:
+        raise InstallError("installed, but the check found problems (above)")
+
+
+def system_uninstall(*, home: Path | None = None, trial: bool = False,
+                     out: Callable[[str], None] = print) -> None:
+    release = active_release(Layout(home or Path.home()))
+    _root_step(release if release is not None and (release / "lib/system_apply.py").is_file() else REPO,
+               ["trial-remove" if trial else "uninstall"], out)
+
+
+def system_check(*, home: Path | None = None, out: Callable[[str], None] = print) -> int:
+    """Report drift: the waiter files against the active release, the PAM line, Quickshell."""
+    lay = Layout(home or Path.home())
+    bad = 0
+    root = settings.file("system-root")
+    release = active_release(lay)
+    for rel, src in SYSTEM_FILES.items():
+        path = root / SYSTEM_TARGET / rel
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
+    state = pam_edit.analyse(system_checks.pam_text())
+    if state.ours == 1 and state.adjacent and state.cue:
+        out("ok   /etc/pam.d/polkit-1: our line is directly above pam_u2f (with cue)")
+    else:
+        out("FAIL /etc/pam.d/polkit-1: our line is missing or not directly above pam_u2f with cue "
+            "(after omarchy-remove-security-fido2, run install.py uninstall --system)")
+        bad += 1
+    if system_checks.quickshell_patched():
+        out(f"ok   Quickshell {system_checks.quickshell_version()} (patched)")
+    else:
+        out(f"warn Quickshell {system_checks.quickshell_version() or '?'} is not the patched build: "
+            "polkit cards no longer hide while they wait")
+    return 1 if bad else 0
+
+
 def main(argv: list[str]) -> int:
     if argv == ["--version"]:
         print(settings.release_version())
@@ -845,15 +1005,30 @@ def main(argv: list[str]) -> int:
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

Run through pkexec-queued, from the installed release (never from a working tree):

  system_apply.py install --release DIR   the waiter files, then our line above pam_u2f
  system_apply.py uninstall               our line out of the PAM file, then the waiter files
  system_apply.py trial --release DIR     the waiter files, and /etc/pam.d/auth-turn-trial: a
                                          copy of polkit-1 with our line (the pamtester check,
                                          before the real file changes)
  system_apply.py trial-remove            the trial service, and the files unless polkit-1 uses them

The PAM file is re-checked here, as root, against the same rules install.py checked; it is backed
up, the new text is checked before it is written (the dry run) and the file after (post-
conditions: not empty, pam_unix present, our line directly above pam_u2f, or gone). A failed
post-condition puts the backup back. Uninstall removes only our line (a backup restore would
undo Omarchy's later edits). `--root` (tests only, refused as root) puts /etc and /usr/local
under another directory.
"""

from __future__ import annotations

import argparse
import datetime
import os
import shutil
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
# installed path -> (release path, mode)
FILES: dict[str, tuple[str, int]] = {
    "bin/auth-turn-pam": ("bin/auth-turn-pam", 0o755),
    "lib/pam_waiter.py": ("lib/pam_waiter.py", 0o644),
    "lib/fido_locks.py": ("polkit-dialog/fido_locks.py", 0o644),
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


def edit_pam(root: Path, change: Callable[[str], str], problems: Callable[[str], list[str]],
             out: Callable[[str], None]) -> bool:
    """Back up, check the new text, write it in place of the old, check again; undo on failure."""
    pam = root / PAM
    text = pam.read_text()
    new = change(text)
    if new == text:
        out(f"{pam}: unchanged")
        return True
    found = problems(new)
    if found:
        out(f"{pam}: refusing, the result would be wrong: {'; '.join(found)}")
        return False
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    backup = pam.with_name(f"{pam.name}.bak-omarchy-auth-prompts-{stamp}")
    shutil.copy2(pam, backup)
    tmp = pam.with_name(f".{pam.name}.new")
    tmp.write_text(new)
    shutil.copymode(pam, tmp)
    st = pam.stat()
    if os.geteuid() == 0:
        os.chown(tmp, st.st_uid, st.st_gid)
    tmp.replace(pam)
    found = problems(pam.read_text())
    if found:
        shutil.copy2(backup, pam)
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
    if args.action == "trial-remove":
        (root / TRIAL).unlink(missing_ok=True)
        if not pam_edit.analyse((root / PAM).read_text()).ours:
            shutil.rmtree(root / TARGET, ignore_errors=True)
        print(f"{root / TRIAL}: removed")
        return 0
    if args.action in ("install", "trial"):
        release: Path | None = args.release
        if release is None or not (release / "lib/pam_waiter.py").is_file():
            print("system_apply.py: --release must name an installed release", file=sys.stderr)
            return 2
        found = pam_edit.install_problems(pam_edit.analyse((root / PAM).read_text()))
        if found:
            print(f"system_apply.py: refusing: {'; '.join(found)}", file=sys.stderr)
            return 1
        install_files(release, root, as_root)
        print(f"{root / TARGET}: installed")
        if args.action == "trial":
            trial = root / TRIAL
            text = pam_edit.insert((root / PAM).read_text())
            found = pam_edit.after_install_problems(text)
            if found:
                print(f"system_apply.py: the trial service would be wrong: {'; '.join(found)}", file=sys.stderr)
                return 1
            trial.write_text(text)
            trial.chmod(0o644)
            print(f"{trial}: written (a copy of polkit-1 with our line)")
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

Expected: `make gate` clean; `make test`: `446 passed`, `176 model tests pass`, `77 askpass model tests pass`, `all passed`.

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

Expected: `make gate` clean; `make test`: `448 passed`, `176 model tests pass`, `77 askpass model tests pass`, `all passed`.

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
from its cgroup exactly as it does for polkit. `tools/pam_trial.py` stands in for a companion: it
waits for that pamtester, lists it in a polkit entry (cancelled, in its turn, or waiting then in its
turn) and removes the entry when pamtester ends. Steps 1–5 add and test it; Steps 6 onwards are live,
install the C2 user side for the first time, and record the results in `machines/omarchy-main.md`.

**Files:**
- Create: `tools/pam_trial.py`
- Test (create): `tests/test_pam_trial.py`

**Interfaces:**
- Consumes: `pam_waiter.parse_helper_unit(..., "auth-turn-trial")`, `turns.TurnList.register_polkit/claim_helpers/update_polkit/remove`, `procs`; `install.py install --system --trial`, `uninstall --system --trial` (Task 15).
- Produces: `tools/pam_trial.py` (`LABEL`, `find_trial(table, uid) -> tuple[int, int, int, int] | None`, `stage(tl, helper, mode) -> PolkitEntry`, CLI `cancelled | turn | wait-then-turn [-s N]`); the live results recorded in `machines/omarchy-main.md`.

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

if TYPE_CHECKING:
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
helper (auth-turn-trial@<n>-<peer>-<uid>.service), so the waiter takes the uid from its cgroup as
it does for polkit. This script waits for that pamtester, writes a polkit entry that lists it, in
MODE, and removes the entry when pamtester ends. It writes to the real turn list: run it only
while nothing else authenticates.

    tools/pam_trial.py cancelled              the waiter skips pam_u2f at once: password prompt
    tools/pam_trial.py turn                   the waiter lets pam_u2f run at once
    tools/pam_trial.py wait-then-turn [-s N]  waiting for N seconds (default 3), then the turn
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent / d) for d in ("lib", "polkit-dialog")]

import procs  # noqa: E402
from pam_waiter import parse_helper_unit  # noqa: E402
from turns import PolkitEntry, TurnList  # noqa: E402

LABEL = "Authorize running 'pamtester trial'"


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
    p.add_argument("mode", choices=["cancelled", "turn", "wait-then-turn"])
    p.add_argument("-s", "--seconds", type=float, default=3.0)
    args = p.parse_args(argv)
    tl = TurnList()
    uid = os.getuid()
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

Expected: `make gate` clean; `make test`: `450 passed`, `176 model tests pass`, `77 askpass model tests pass`, `all passed`.

- [ ] **Step 5: Commit**

```bash
git add tests/test_pam_trial.py tools/pam_trial.py
git commit -q -m "C2 task 17: tools/pam_trial.py, the pamtester trial's user half

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

From here on the user is present for every step. **Before every command that can show a prompt, say which prompt appears and what to do with it**, and check `pgrep -x pkexec` prints nothing. Root commands go through `pkexec-queued` (each shows the polkit card: the user approves it with the key). If anything goes wrong: `/usr/bin/python3 -I install.py uninstall --system --trial` removes the trial, `/usr/bin/python3 -I install.py rollback` re-activates the C1 release.

- [ ] **Step 6: Install the user side (no system change) and restart the shell**

```bash
git status --short                       # clean: install refuses a dirty tree
make gate && make test
pgrep -x pkexec; auth-turn list           # nothing pending
/usr/bin/python3 -I install.py install --no-restart
/usr/bin/python3 -I install.py status     # "drift": []
```

Expected: `Active release: <version>`. Tell the user: the C2 user side is active (the companion, the ssh gate on the key scan, the queue line); `/etc` is untouched and polkit requests still run `pam_u2f` at once (no waiter yet, so every companion says `turn`).

Then the guarded restart: run `pgrep -x pkexec; pgrep -f polkit-agent-helper-1; ls /run/user/$(id -u)/omarchy-auth-prompts/ssh-askpass/ 2>/dev/null`; with all three empty say "the shell restarts now (the bar blinks)" and run `setsid omarchy-restart-shell >/dev/null 2>&1 </dev/null &`, then `journalctl --user --since "-30 s" -o cat | grep "polkit agent registered"`.

- [ ] **Step 7: Smoke test of the new card**

Say: "a polkit card appears at once; approve it with your key". In a second terminal run `watch -n 0.3 auth-turn list` first, then:

```bash
pgrep -x pkexec; pkexec-queued /usr/bin/true; echo "exit $?"
journalctl --user --since "-2 min" -o cat | grep -i -e "omarchy polkit" -e TypeError -e ReferenceError
```

Expected: the card as before (within ~0.3 s), `exit 0`; while it was up the list showed `1 pkexec locked pkexec /usr/bin/true …` and `2 polkit turn Authorize running '/usr/bin/true' — bash (pid …) in …` (linked: the polkit entry carries the pkexec entry's requester); no QML errors.

- [ ] **Step 8: pamtester**

```bash
command -v pamtester || echo missing
```

If it is missing, ask the user whether they want to install it themselves from the AUR (`yay -S pamtester`; do not install it for them). If they decline, skip Steps 9–13, write "pamtester trial skipped" in `machines/omarchy-main.md`, and go to Task 18 (its real requests exercise the waiter).

- [ ] **Step 9: The trial service**

Say: "one polkit card for pkexec appears (approve it); it installs the waiter under /usr/local/lib/omarchy-auth-prompts and writes /etc/pam.d/auth-turn-trial; /etc/pam.d/polkit-1 is not touched".

```bash
mkdir -p /tmp/claude-1000/c2-measure && cp /etc/pam.d/polkit-1 /tmp/claude-1000/c2-measure/polkit-1.before
pgrep -x pkexec; /usr/bin/python3 -I install.py install --system --trial
cat /etc/pam.d/auth-turn-trial
cmp /etc/pam.d/polkit-1 /tmp/claude-1000/c2-measure/polkit-1.before && echo polkit-1-unchanged
ls -l /usr/local/lib/omarchy-auth-prompts/bin /usr/local/lib/omarchy-auth-prompts/lib
```

Expected: `/etc/pam.d/auth-turn-trial: written (a copy of polkit-1 with our line)`; the trial file is polkit-1 with `auth      [success=1 default=ignore]  pam_exec.so quiet quiet_log /usr/local/lib/omarchy-auth-prompts/bin/auth-turn-pam` directly above `pam_u2f`; `polkit-1-unchanged`; the files are `root root`, `-rwxr-xr-x` / `-rw-r--r--`.

- [ ] **Step 10: Trial A — nothing lists the helper (the fallback)**

Say: "first a polkit card for pkexec (approve it); then, in this terminal, pamtester asks for a touch about 2 s after it starts (touch the key)".

```bash
pgrep -x pkexec
pkexec-queued systemd-run --pty --wait --quiet --collect --unit=auth-turn-trial@1-0-0-$(id -u) \
  /usr/bin/pamtester auth-turn-trial "$USER" authenticate
journalctl -t auth-turn-pam --since "-2 min" -o cat
```

Expected: a pause of about 2 s, `Please touch the FIDO authenticator.`, then `pamtester: successfully authenticated`; the journal says `no entry lists this helper: running pam_u2f`.

- [ ] **Step 11: Trial B — cancelled: the skip ends promptly**

In a second terminal the user can see: `tools/pam_trial.py cancelled` (it prints `start pamtester now`). Say: "a polkit card for pkexec (approve it); then pamtester shows `Password:` at once, with no touch prompt: just press Enter (an empty password fails)". Then, in the first terminal, the same command as in Step 10.

Expected: no touch prompt; `Password:` within about half a second of pamtester starting; after Enter `pamtester: Authentication failure`; the second terminal prints `pamtester <pid> listed as cancelled` and `pamtester ended after <t> s`; the journal says `request cancelled or superseded: skipping pam_u2f`. Record the time to `Password:`.

- [ ] **Step 12: Trials C and D — the turn, at once and after a wait**

Second terminal: `tools/pam_trial.py turn`; first terminal: the Step 10 command (say: "a polkit card, then a touch prompt at once: touch the key"). Expected: the touch prompt with no 2 s pause, `successfully authenticated`.

Second terminal: `tools/pam_trial.py wait-then-turn -s 3`; first terminal: the Step 10 command (say: "a polkit card, then about 3 s of nothing, then a touch prompt"). Expected: the touch prompt about 3 s after pamtester starts (`turn after 3.0 s` in the second terminal).

- [ ] **Step 13: Remove the trial and record**

Say: "one polkit card for pkexec (approve it)".

```bash
pgrep -x pkexec; /usr/bin/python3 -I install.py uninstall --system --trial
ls /usr/local/lib/omarchy-auth-prompts 2>&1; ls /etc/pam.d/auth-turn-trial 2>&1
```

Expected: `/etc/pam.d/auth-turn-trial: removed`; both `ls` say `No such file or directory`.

Add to `machines/omarchy-main.md` under "C2 measurements" the four trial results (pause before the touch prompt in A, time to `Password:` in B, C at once, D after ~3 s) and the journal lines, then:

```bash
git add machines/omarchy-main.md
git commit -q -m "C2 pamtester trial: fallback, skip, turn and wait-then-turn on a throwaway PAM service

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

---

### Task 18: install the root waiter and test end to end — LIVE, with the user present

**Files:**
- Modify: `machines/omarchy-main.md` (installed state and live results)

**Interfaces:**
- Consumes: everything above, installed: the user side (Task 17 Step 6) and now `install.py install --system` (Task 15).
- Produces: `/usr/local/lib/omarchy-auth-prompts/` and our line in `/etc/pam.d/polkit-1`; the live results.

The user is present for all of it. **Before every command that can show a prompt, say which prompt appears and what to do**; check `pgrep -x pkexec` is empty before each. Root commands go through `pkexec-queued`. The polkit requests that must wait hidden (Steps 4–7) come from D-Bus clients (`systemctl`, `busctl`), not from `pkexec`: `pkexec-queued` would wait on the key itself (Step 3 shows that path). `systemd-timesyncd` is restarted only because restarting it is harmless. Way back at any point: `/usr/bin/python3 -I install.py uninstall --system` (one polkit card) removes our line and the files; `sudo` stays untouched.

"Brave's security-key window" below means: in Brave, a site's "sign in with a security key" (e.g. https://webauthn.io, "Authenticate") left open, never touched; the user closes it with its Cancel button when asked.

- [ ] **Step 1: Dry run**

```bash
pgrep -x pkexec; /usr/bin/python3 -I install.py install --system --dry-run
```

Expected: no refusal; the diff adds exactly `+auth      [success=1 default=ignore]  pam_exec.so quiet quiet_log /usr/local/lib/omarchy-auth-prompts/bin/auth-turn-pam` above the `pam_u2f` line, and the three files. Show it to the user; go on only with their OK.

- [ ] **Step 2: Install**

Say: "one polkit card for pkexec (approve it with your key); from then on every polkit request goes through the waiter".

```bash
pgrep -x pkexec; /usr/bin/python3 -I install.py install --system
cat /etc/pam.d/polkit-1
```

Expected: `/etc/pam.d/polkit-1: changed (backup /etc/pam.d/polkit-1.bak-omarchy-auth-prompts-<stamp>)`, then only `ok` lines from the check, including `ok   Quickshell 0.3.1-1.1 (patched)`.

- [ ] **Step 3: Nothing busy, then `pkexec-queued` waiting on Brave**

Say: "a polkit card appears at once; approve it". `time pkexec-queued /usr/bin/true` — expected: the card within ~0.5 s, `exit 0`; `journalctl -t auth-turn-pam --since "-1 min" -o cat` prints nothing (a normal turn is not logged; in particular no `no entry lists this helper`).

Then ask the user to open Brave's security-key window. `auth-turn list` — expected: `  key    Brave (brave, pid <n>) — has the key open, not queued`. Say: "no card yet; the terminal and, after 1.5 s, a notification say the key is in use by Brave; then close Brave's window: the card appears; approve it". Run `pkexec-queued /usr/bin/true`. Expected: `pkexec-queued: waiting: security key in use by Brave (Ctrl-C to cancel)`; a critical toast `Authorization waiting · next in line · auth-xxxx` with the body `pkexec /usr/bin/true — your security key is in use by Brave. Finish or close Brave's security-key window. Click to cancel.`; after the user closes Brave's window, the toast goes and the card appears; `exit 0`.

- [ ] **Step 4: A D-Bus request waits hidden, then shows with the input guard**

Brave's window open again. Say: "no card will appear and the keyboard stays yours; after 1.5 s a notification; keep typing in another window for a few seconds, then close Brave's window: the card appears and ignores keys for a moment; approve it with your key".

```bash
pgrep -x pkexec; systemctl restart systemd-timesyncd; echo "exit $?"
```

While it waits (another terminal): `auth-turn list` shows the key line and `1 polkit waiting Authentication is required to restart 'systemd-timesyncd.service'.` (systemd's message, as the card's label shows it); `hyprctl layers | grep -c omarchy-polkit` prints 0 (no layer). Expected after the close: the card at once; letters typed at that moment do not land in it; touch; `exit 0`; toast gone.

- [ ] **Step 5: A click on the waiting notification cancels; a client that gives up is a quiet end**

Brave's window open. Say: "no card; click the notification when it appears". `systemctl restart systemd-timesyncd; echo "exit $?"` — expected: after the click the toast goes, `systemctl` fails (authorization dismissed), `auth-turn list` shows no polkit line within ~1 s, and `journalctl -t auth-turn-pam --since "-1 min" -o cat` says `request cancelled or superseded: skipping pam_u2f`.

Again, with Brave's window open, and this time no click (say: "do nothing for 30 s"): `systemctl restart systemd-timesyncd` fails by itself after 25 s (systemctl's D-Bus timeout); expected: the toast goes with it, no "cancelled" notification, and `tail -3 ~/.local/state/omarchy-auth-prompts/events.log` has no `polkit-limit` line.

- [ ] **Step 6: The 60 s limit**

Brave's window open. Say: "no card; wait a minute: a notification says the authorization was cancelled because Brave had the key". `busctl` allows a longer wait than `systemctl`:

```bash
pgrep -x pkexec
busctl call --timeout=90 --allow-interactive-authorization=yes org.freedesktop.systemd1 /org/freedesktop/systemd1 \
  org.freedesktop.systemd1.Manager RestartUnit ss systemd-timesyncd.service replace; echo "exit $?"
tail -1 ~/.local/state/omarchy-auth-prompts/events.log
```

Expected: at 60 s the waiting toast is replaced by `Authorization cancelled: Brave had your security key for 60 s` (body: the label); `busctl` fails; the log's last line has `"kind": "polkit-limit"`. The user closes Brave's window.

- [ ] **Step 7: The lock screen while a request waits hidden**

Brave's window open. Say: "no card; lock the screen (Super+Ctrl+L), wait 2 s, unlock". `systemctl restart systemd-timesyncd` — expected: the request is cancelled while locked (`systemctl` fails), and after unlock the notice `Privileged request blocked` names it. The user closes Brave's window.

- [ ] **Step 8: Mid-request: Brave takes the key while the polkit card asks for a touch**

Say: "a polkit card asks for a touch: do NOT touch; instead open Brave's security-key window: the card closes and a notification says Brave opened your key". `pkexec-queued /usr/bin/true; echo "exit $?"` — expected: the card closes within ~0.5 s of Brave's window, toast `Authorization cancelled: Brave opened your security key — run it again when Brave is done`, non-zero exit, `"kind": "polkit-taken"` in `events.log`. Two programs talked to the key at once here (the case this rule reacts to): the key may not answer for about 30 s; the user closes Brave's window and waits that long before Step 9.

- [ ] **Step 9: ssh — waiting on Brave, and fido2-token taking the key mid-login**

Only with the user's agreement to a fresh security-key login (`ssh -o ControlPath=none` bypasses the master). With Brave's window open, the user runs in their terminal `ssh -o ControlPath=none old-tower true` (say: "it waits; a notification `SSH login waiting`; close Brave's window, then enter the PIN and touch as usual"). Expected: `auth-turn: ssh ntw@office-tower-omarchy waits: security key in use by Brave`, the toast, then the normal login after the close.

Then the user starts it again and, **at the PIN prompt** (no helper on the key then), says "now"; you run `fido2-token -I /dev/hidraw2` (a locking read of the key's info, no PIN, no touch; say so first). Expected: the user's terminal shows `auth-turn: cancelled: security key taken by fido2-token`, ssh ends, toast `SSH login cancelled: fido2-token opened your security key — run it again when fido2-token is done`, `"kind": "ssh-taken"` in the log.

- [ ] **Step 10: Wrong PIN (only if the user agrees to spend one PIN try)**

The user runs `ssh -o ControlPath=none old-tower true` and types a wrong PIN once. Expected: the login fails, then `Wrong PIN for your security key: <n> tries left` (one fewer than the queue line showed), `"kind": "ssh-wrong-pin"` in the log. A correct PIN on the next login resets the key's count; tell the user.

- [ ] **Step 11: The contact sheet**

Say: "about 30 cards flash on the focused monitor; nothing is a real request". `pgrep -x pkexec; tools/contact_sheet.py /tmp/claude-1000/c2-contact` — show `/tmp/claude-1000/c2-contact/contact-sheet.png` to the user (the polkit queue card and the ten C2 text tiles at the end) and note any wording they want changed (a follow-up commit in `lib/notices.py` and its tests).

- [ ] **Step 12: Final checks and record**

```bash
/usr/bin/python3 -I install.py install --system --check
journalctl -t auth-turn-pam --since today -o cat | sort | uniq -c
auth-turn list
```

Expected: all `ok`; the journal shows only the lines the steps above explain (`skipping pam_u2f` for Steps 5–8's cancels; never `no entry lists this helper` during a normal request: if it appears, the claim took longer than 2 s — record it, and raise `claim_wait` as in Task 3 Step 6); the list is empty.

Write in `machines/omarchy-main.md`: what is installed (`/usr/local/lib/omarchy-auth-prompts/`, the PAM line and its backup, the release version), and Steps 3–10's results with times. Then:

```bash
git add machines/omarchy-main.md
git commit -q -m "C2 installed on omarchy-main: root waiter, live results

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

---

### Task 19: docs

**Files:**
- Modify: `README.md`, `CLAUDE.md`, `skills/security-keys/SKILL.md`, `machines/omarchy-main.md` (if anything is still missing)
- Modify (in `~/machine-configuration-omarchy-main`): `yubikey/README.md`, `skills/omarchy-main/SKILL.md`

**Interfaces:**
- Consumes: the behaviour shipped in Tasks 1–18.
- Produces: the docs that tell people and agents how C2 behaves.

- [ ] **Step 1: README.md**

Replace the section "In progress: one turn for every prompt" with "One turn for every prompt (C1 + C2)" covering: a request shows no card until its turn and a free key; the waiting notification (critical, click to cancel) and the limits (polkit 60 s, ssh 2 min, total waiting); `auth-turn list` (outside programs first, `lock`/`open`/`waiting`); a program taking the key mid-request cancels ours (polkit only while `pam_u2f` is on the key); the wrong-PIN notification; the root waiter (`install.py install --system`, `--check`, `uninstall --system`; it obeys the companion; exit 0 only skips `pam_u2f`, never grants); the prerequisites (the patched Quickshell `0.3.1-1.1`, the socket-activated helper, `cue` on the `pam_u2f` line); that `beginFlow` may run from `flowChanged` and starts one companion per cookie (handoff `2026-10-06-polkit-dialog-flow-change-guard.md`). In "What is here" add `lib/` modules `keyuse`, `polkit_session`, `pam_waiter`, `notices`, `system_apply` and `tools/key_survey.py`, `tools/pam_trial.py`.

- [ ] **Step 2: CLAUDE.md**

Add: "`/etc/pam.d/polkit-1` carries the root PAM waiter's line directly above `pam_u2f`; change it only through `install.py install --system` / `uninstall --system` (never by hand). Before `omarchy-remove-security-fido2`, run `install.py uninstall --system`; `install.py install --system --check` reports drift. A polkit card can be hidden while the key is busy: look for the `Authorization waiting` notification (`auth-turn list` shows who has the key)."

- [ ] **Step 3: skills/security-keys/SKILL.md**

Add to the rules: a request may wait with no card (the notification and `auth-turn list` say why); never open the key from a tool (`fido2-token`, `ykman`, a browser's WebAuthn) while an ssh login or a polkit touch prompt is on it: it now cancels that request ("security key taken by …"); `pkexec-queued` may print `waiting: security key in use by …` and exits 130 when the user cancels from the notification; the waiter is root-owned under `/usr/local/lib/omarchy-auth-prompts/`.

- [ ] **Step 4: In `~/machine-configuration-omarchy-main`**

`yubikey/README.md`: the install table gains `/usr/local/lib/omarchy-auth-prompts/` and the line in `/etc/pam.d/polkit-1` (with `install.py install --system` / `uninstall --system`). `skills/omarchy-main/SKILL.md`, "pkexec with a YubiKey touch": the card may stay hidden while another program has the key; the notification says which; a click cancels.

- [ ] **Step 5: Gate, tests, commit**

```bash
make gate && make test
git add README.md CLAUDE.md skills/security-keys/SKILL.md machines/omarchy-main.md
git commit -q -m "C2 docs: hidden cards while the key is busy, notifications, the root waiter

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
cd ~/machine-configuration-omarchy-main && git add yubikey/README.md skills/omarchy-main/SKILL.md && git commit -q -m "auth-prompts C2 installed: root PAM waiter, polkit cards wait for a free key

Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>"
```

If Task 0 Step 2 was skipped, also `git checkout main -- docs/superpowers/specs/2026-10-06-c2-key-busy-turns-design.md docs/superpowers/specs/2026-10-06-c2-key-busy-turns-review.md docs/superpowers/plans/2026-10-06-c2-key-busy-turns.md` and include them in this commit.

Then finish the branch with superpowers:finishing-a-development-branch (merge `c2-key-busy-turns` into `main` after `c1-ssh-turns`, push, remove the worktree); after the merge, re-run `/usr/bin/python3 -I install.py install` from the main checkout so the installed release is the merged commit, and `install.py install --system` (one polkit card) so the root files match it (`--check` says so if not).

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
| Ready: link's place, polkit never waits for pkexec, pkexec never while polkit lives, externals, count of queued only | Task 4 (`ready`, tests for the B1 sequences) |
| PAM waiter: exits, loop, dirfd reads and caps, cgroup uid, obey, safety check, fallbacks, PAM adjacency, alarm, root-owned, `-I` | Task 5; installed in 15; tried in 17; live in 18 |
| polkit side: visibility follows PAM, companion per cookie from `beginFlow` and at load, stdin start line, claiming, decide, output lines, notification, cancel order, deadline, mid-request, D-Bus cancel = end, SIGTERM, pruning | Tasks 9, 10, 11 |
| Card: waiting = no window, lock check while active, input guard, no companion = today | Task 11 |
| Gate: terminal line, notification, click cancel by pid and start, limit text | Task 12 |
| `pkexec-queued` terminal line; no turn while a polkit entry lives | Task 14 |
| Watchdog: mid-request, connect pauses the grace, wrong PIN inside the turn with plug identity | Task 13 |
| Scan triggers: inotify on FIDO nodes | Task 2 (`keywatch`), used in 10, 12, 13 |
| Notifications and names: `-p -u critical -r`, `--exec auth-turn cancel --seq --start`, token, dismiss through the shell, wording, one notifier, `events.log`, one name table with JS twins on truncated comms | Tasks 1, 7 |
| Failures table (waiter missing, shell down, companion dies, PAM message while waiting, unreadable scan, notification fails, wrong runtime dir, PAM file edited) | Tasks 5 (fallbacks), 10 (`prune_stale`, errors say `turn`), 11 (companion exit shows the card), 7 (`notify-failed`), 8/15 (`--check`) |
| Upgrade from C1: v1 stays, install refuses while C1 processes run, the waiter reads a stable subset | Tasks 4 (C1 validator test), 15 (`auth_turn_processes`), 5 |
| Install: preconditions (socket, setuid, patched Quickshell, one `pam_u2f`, `pam_unix`, our line), root files, dry run, backup, insert, post-conditions, line-removal uninstall, `--check`, `sudo` untouched | Tasks 8, 15 |
| Testing: automated list | Tasks 4–16 (each item has a named test); contact sheet Task 16; live pamtester Task 17; live end-to-end Task 18 |
| To measure while planning (passkey autofill, daily openers, start-to-claim) | Task 3 (with decision rules), re-checked in Task 18 Step 12 |
| Out of scope (C3, old tower, upstream, `sudo`) | not touched |

Placeholder scan: every step that changes code carries the code (new files in full, changes as unified diffs against the previous task's tree, produced from a replay where each task passed `make gate` and `make test`); the `<…>` fields left are only in the live tasks' records (`machines/omarchy-main.md`), where the measured values go.

Type consistency: names and signatures in each task's Interfaces block were checked against the replayed code (`KeyBusy`, `Verdict`, `ready`, `wait_turn(verdict=, on_wait=(Verdict, float))`, `register_polkit(agent=, token=, limit=)`, `claim_helpers`, `Look.busy()/taken()`, `HelperUnit`, `parse_helper_unit(text, prefix)`, `WaitingNotice.update(waited, summary, body)`, `Session.tick/line/end`, `system_install/system_trial/system_uninstall/system_check`).
