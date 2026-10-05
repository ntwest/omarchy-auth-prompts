# Auth prompt queue: one live prompt at a time

Status: **superseded** (2026-10-05) by the review in
[`2026-10-05-auth-prompt-queue-review.md`](2026-10-05-auth-prompt-queue-review.md): several
foundations below are false (Quickshell does not serialise polkit; the waiter cannot write
`/run/user`). Kept for the decisions table. Project C gets a new spec.

## Goal

Every prompt that uses the YubiKey or a password on an Omarchy desktop resolves **one at a time,
in arrival order, and is never silently lost**. Today two kinds of prompt can be live at once: the
local polkit dialog (`ntw.polkit`) and the SSH askpass dialog (`ntw.ssh-askpass`).

Why it matters:

- A PIN typed into the wrong field costs a YubiKey PIN retry (3 consecutive wrong tries block the
  key until it is replugged, 8 block it permanently), or an account password attempt.
- A touch goes to whichever program holds the key, so it can approve the wrong request.
- Two programs on the key at once can wedge its FIDO applet for ~30 s
  ([`plans/device-contention.md`](../../../plans/device-contention.md)).

## Decisions (from the user)

| Topic | Decision |
|---|---|
| Machines | omarchy-main first; then office-tower-omarchy **and the laptop**, from this repo |
| Screen locked when a polkit request arrives | **Cancel, as today**, with a notification after unlock (unchanged mitigation, see `plans/security-locked-and-remote.md`) |
| Polkit request queued behind SSH | Held up to **60 s**, then fails open |
| SSH queued behind polkit | Waits up to **2 min**, then gives up cleanly (login fails) |
| Notifications | On **timeouts and system cancels** (lock screen) only, **never on the user's own Escape**; every one names **the action and who asked** |
| Waiting prompts | **Show nothing** of their own. The live dialog shows a queue line ("Next: …"). Escape cancels the live prompt; the next then goes live |
| No "cancel all" | Escape skips one at a time; the dialog cannot reach requests still in Quickshell's queue |
| An SSH login holds the turn | From before ssh first reads the key through the PIN and the touch |
| Names | Runtime `/run/user/<uid>/omarchy-auth-prompts/`, persistent `~/.local/state/omarchy-auth-prompts/` |
| Languages | QML/JS for dialogs; **stdlib-only Python** (system `/usr/bin/python3`) for shared logic, the PAM waiter, the askpass and the installer; bash only for the `yk-ssh` wrapper |
| Tooling | uv, Makefile, ruff and basedpyright **strict** per the `writing-python` baseline; no dev container |
| Out of scope | Terminal `sudo` (untouched: the way back), lock-screen unlock with the key, key enrolment |

## What exists and is kept

- **Quickshell already serialises polkit requests**: `PolkitAgentImpl::initiateAuthentication`
  queues them and starts the next PAM conversation only when the previous ends. Two `pkexec`
  calls therefore never overlap; they only lack a visible queue.
- **The dialog cannot hold PAM back**: Quickshell starts PAM and only then notifies QML
  (`onAuthenticationRequestStarted` is a notification, not a gate). Holding back has to happen
  inside PAM, before `pam_u2f`.
- **`fido-wait-free`** (old tower, 2026-09-20): `auth optional pam_exec.so` before `pam_u2f`;
  waits up to 2 s for no lockless opener on the key; never opens the key; always exits 0; SIGALRM
  backstop; fast path 49 ms. Its rules carry over unchanged.
- **Lock-screen cancel** in `ntw.polkit`: checks `omarchy-hyprland-session-locked` on open and
  every 500 ms; cancels; notifies after unlock.
- `fido_locks.py` (one parser for `/proc/locks` and openers), `security-key-status.py`.

## Architecture

```
            /run/user/<uid>/omarchy-auth-prompts/          ~/.local/state/omarchy-auth-prompts/
            ├── turns/   <id>.json  (one per prompt)        └── events.log  (persistent, appended
            ├── events/  <ts>-<id>.json (one per event)                      by the shell)
            └── ssh-askpass/  r.<rand>  (PIN reply FIFOs)

  pkexec ─► polkitd ─► Quickshell queue ─► PAM (polkit-1):
                                            auth optional  pam_exec.so … auth-turn-wait   ◄─ NEW
                                            auth sufficient pam_u2f.so …
                                            auth required  pam_unix.so
  yk-ssh ─► (wait for turn) ─► ssh ─► omarchy-ssh-askpass (PIN) ─► ssh-sk-helper ─► askpass (touch)
  ntw.polkit / ntw.ssh-askpass dialogs: read turns/ (display only), turn events into notifications
```

### Units

| Unit | Runs as | Purpose | Depends on |
|---|---|---|---|
| `turns.py` | anyone | The only reader/writer of `turns/`: add, remove, list live entries in order, stale cleanup, "is it my turn" | stdlib |
| `events.py` | anyone | Write one event file; the shell's reader appends to `events.log` and notifies | stdlib |
| `fido_locks.py` | anyone | Existing: FIDO nodes from sysfs, `/proc/locks`, lockless openers. Never opens a device | stdlib |
| `requester.py` | user | "Who asked": walk a PID's parent chain to a readable `name (pid N) in <terminal or app>` | stdlib |
| `auth-turn-wait` | root, inside `polkit-agent-helper@.service` via `pam_exec` | `fido-wait-free` extended: register the polkit turn, wait for turn **and** a free key, return | turns, events, fido_locks |
| `omarchy-ssh-askpass` | user, child of ssh | Python rewrite of today's bash: register/hold the SSH turn, wait, show PIN/touch via the plugin | turns, events, requester |
| `yk-ssh` | user | bash wrapper: wait for the turn **before** ssh runs (ssh's `Match exec yk-has-cred` reads the key), then run ssh with the askpass | `auth-turn` CLI from turns |
| `ntw.polkit` | in the shell | Hide while its polkit entry is not first; queue line; who-asked in lock-cancel notifications; event reader | turns (read), events |
| `ntw.ssh-askpass` | in the shell | Queue line; otherwise unchanged | turns (read) |
| `install.py` | root for PAM parts | Install/uninstall each part; replaces the bash installers | — |

Code installed for the PAM path lives **root-owned** in `/usr/local/lib/omarchy-auth-prompts/`
with entry points in `/usr/local/bin/`, so the root path never runs a file the user can edit.
User-side pieces (askpass, `yk-ssh`, plugins) may symlink to the repo.

### Turn entries

`turns/<id>.json`, written atomically (temp file in the same directory, `fsync`, `rename`):

```json
{"v": 1, "id": "…", "kind": "polkit|ssh", "label": "…", "requester": "…",
 "started": 1791190000.123, "pid": 4711, "pid_start": 123456789}
```

- **Order** is `started`, ties broken by `id`. The first **live** entry has the turn.
- **Live** means `pid` exists and its `/proc/<pid>/stat` start time equals `pid_start` (guards
  against PID reuse). Anything else is stale: ignored, and removed by whoever notices.
- **Malformed** files (unparseable, wrong version, half written) are ignored, never fatal.
- `kind: polkit` entries: `pid` is the waiter's own parent, the `polkit-agent-helper-1` process,
  so the entry lives exactly as long as that PAM conversation. `label` is "polkit request"; the
  dialog knows the real action text and shows that (only one polkit flow is live at a time, so
  the single polkit entry is the live flow).
- `kind: ssh` entries: `pid` is the **ssh process** (`yk-ssh`'s child), not an askpass call, so
  the turn spans both askpass invocations (PIN, then touch) and survives a wrong-PIN retry.

### Safety rules for root writing into a user-owned directory

The waiter runs as root and writes into `/run/user/<uid>/…`, which the user owns. A same-user
attacker could plant symlinks there. So the waiter:

- resolves `<uid>` from `PAM_USER` (via `pwd`), never from the environment's paths;
- opens the runtime directory with `O_DIRECTORY|O_NOFOLLOW` and checks `st_uid == <uid>` and
  mode `0700`, else behaves as if there is no turn list;
- creates its files with `openat`-style calls relative to that directory fd, `O_CREAT|O_EXCL|
  O_NOFOLLOW`, mode `0644`, then `fchown` to `<uid>` so the user side can delete them;
- never follows, reads through, or deletes anything outside `turns/` and `events/`.

The worst a same-user attacker can do is **delay** polkit requests (by faking a live entry),
bounded at 60 s, after which the request proceeds. That is no gain: same-user code can already
fake prompts. Recorded as accepted.

## Behaviour

### A. One `pkexec`, nothing else (the common case)

Waiter registers, sees itself first and the key free (target < 100 ms), returns; `pam_u2f`
proceeds; dialog behaves as today. `pam_exec` runs once, in `auth`, so the waiter cannot remove
its entry when PAM finishes. Removal is by **liveness**: the entry's `pid` is the helper process,
which exits when the conversation ends, and the next reader removes it. The dialog also removes
it on flow completion as a backstop.

### B. SSH first, then `pkexec`

The SSH entry is first. The `pkexec` waiter registers second and **holds before `pam_u2f`**.
`ntw.polkit` sees its flow active but its entry not first, so it **shows no window** (no layer,
scrim, focus or input). The SSH card shows `Next: Authorize running '…' (claude, pid 4711) · Esc
skips this one`. When ssh releases its turn (touch prompt closed, or ssh exited), the waiter sees
its turn within ~100 ms and returns; the polkit dialog appears.

**Waiter timeout (60 s):** the waiter writes an `override` event and returns (fail open). The SSH
askpass, seeing an override aimed at its turn, **gives up** (exit 1: the login fails), writes a
`ssh-yielded` event, and closes its card, so two prompts are never live. Notification names both.

### C. `pkexec` first, then SSH

`yk-ssh` registers and waits **before** running ssh, so ssh's `Match exec` key read cannot
overlap. The polkit card shows the queue line. When polkit's entry goes (helper exited), `yk-ssh`
runs ssh; the askpass finds the turn already held by its ssh process (`yk-ssh` hands the turn to
the ssh child by rewriting the entry's `pid` before `exec`).

**SSH timeout (2 min):** `yk-ssh` gives up, writes an event, exits non-zero. Notification names
the SSH target and who ran `yk-ssh`.

### D. Two `pkexec`

Quickshell serialises them; the waiter sees one at a time. The queue line counts waiting `pkexec`
processes of this user other than the live one (best effort: polkit clients that are not `pkexec`
are not counted), plus turn entries.

### E. Screen locked

Unchanged cancel. The notification after unlock gains **who asked**: the dialog finds the
cancelled request's `pkexec` (matching the command in the flow message against `pkexec`
processes' argv) and its parent chain via `requester.py`. A queued SSH prompt does nothing at the
lock screen: its turn cannot come while polkit requests are being cancelled, and it times out
with a notification if the lock outlasts 2 min.

### F. Failure handling

| Failure | Behaviour |
|---|---|
| Stale entry | Ignored, removed |
| No or unusable runtime dir | Waiter = today's `fido-wait-free` (2 s key-free wait only); dialogs = today's look |
| Waiter bug or hang | Always exits 0; SIGALRM at 60 s + poll + scan + 2 s; `optional` ignores failure |
| Waiter missing | `pam_exec` fails, `optional` ignores it: authentication as today (tested on the old tower) |
| User presses Escape | That prompt ends, its entry goes, the next goes live; no event, no notification |
| Shell restarts mid-request | In-flight polkit request is lost (as today); never restart with `pkexec` pending |

### Events and notifications

The waiter cannot write the persistent log: `polkit-agent-helper@.service` has
`ProtectHome=read-only`. So every writer drops one JSON file into `events/`; `ntw.polkit` watches
that directory, appends each event to `~/.local/state/omarchy-auth-prompts/events.log`, sends the
notification, and deletes the file. Event kinds: `polkit-timeout-override`, `ssh-yielded`,
`ssh-timeout`, `polkit-cancelled-locked`. Each carries `action`, `requester`, `time`.

## Code and tooling

- `src/omarchy_auth_prompts/` package; thin entry scripts. Stdlib only, Python ≥ 3.14 (both
  towers run 3.14; check the laptop).
- `pyproject.toml`: no runtime deps; uv `dev` group (`pytest`); ruff `select = E W F I B UP SIM
  C4 PERF RET PT RUF FA PTH TC PIE PLE`, `ignore = E501 COM812`; basedpyright
  `typeCheckingMode = "strict"`, `reportUnnecessaryTypeIgnoreComment`, `reportImplicitOverride`,
  `reportUnannotatedClassAttribute`, `failOnWarnings`.
- `Makefile`: `help`, `gate` (ruff + basedpyright), `test` (pytest + `node test-model.js`),
  `install`, `uninstall`.
- Existing Python (`fido_locks.py`, `security-key-status.py`, `fido-wait-free.py`,
  `fido-contention-watch.py`, `pam-u2f-trace.py`, live-test helpers) is brought under the strict
  gate **first**, so the gate starts green.
- `install.py` keeps the old installer's guards: backup; insert immediately before the first
  **live** `auth … pam_u2f` line; result must have exactly one more line and still contain
  `pam_u2f` and `pam_unix`; refuse otherwise. `--uninstall` with the same care (never leaves an
  empty `/etc/pam.d/polkit-1`, which would fall back to `pam_deny`).

## Testing

**Automated (`make test`):** turns ordering, staleness incl. PID reuse, malformed files, missing
dir; root-safety (symlinked dir/file refused); waiter exits 0 on every path, 60 s bound, ~100 ms
hand-over, fast path; **never opens a key device** (inotify `OPEN` count 0 over 20 runs); askpass
waits, gives up at 2 min, yields on override, reply only via FIFO; events written for timeouts
and lock cancels, none for Escape; queue-line and visibility rules as pure JS functions in
`test-model.js`; `make gate` clean.

**Live, at the key (user present):** (1) `pkexec` alone; (2) SSH then `pkexec`; (3) `pkexec` then
SSH; (4) two `pkexec`; (5) Escape on live; (6) locked + `pkexec`, notification names requester;
(7) both timeouts; (8) waiter removed → authentication as today.

## Rollout (omarchy-main)

1. Repo groundwork: pyproject, Makefile, package layout, existing code green under the gate.
2. `turns`, `events`, `requester`; SSH side (askpass rewrite, `yk-ssh`, plugin queue line).
3. `ntw.polkit`: hide-when-not-first, queue line, requester in notifications, event reader. Shell
   restart with no `pkexec` in flight.
4. PAM waiter via `install.py` (one `pkexec`); `sudo` untouched.
5. Live tests 1–8.
6. Docs: `machines/omarchy-main.md`, `skills/security-keys`, the machine repo's pointer.

Old tower and laptop follow from the same repo, each with its own `machines/<host>.md`.

## Open questions

- Laptop: Python version, fingerprint reader (the dialog's fingerprint mode interacts with
  "hide while not first"), lid-closed behaviour.
- Whether `fido-contention-watch` (root service, not ported) is wanted here at all.
