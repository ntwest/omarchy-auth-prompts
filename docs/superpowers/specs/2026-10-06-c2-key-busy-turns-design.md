# C2: polkit takes turns, and nothing prompts while another program has the key

Design v2, 2026-10-06. Builds on C1 (`2026-10-05-c1-ssh-turns-design.md`, branch `c1-ssh-turns`).
v1 was red-teamed by three reviews (security/PAM, races, feasibility/UX); their reports are in
`.superpowers/c2-review/` and are summarised in `2026-10-06-c2-key-busy-turns-review.md`. Earlier
notes: `2026-10-05-auth-prompt-queue-design.md` (superseded) and its review.

## Goal

One rule for SSH logins and polkit requests: **a request shows no card, and takes no keyboard
grab, until it is its turn and no other program is using the security key.** While it waits, a
notification says what is waiting and who has the key; clicking it cancels. Programs outside our
queue that use the key appear in the turn list, so cards, notifications and `auth-turn list` agree.
If such a program takes the key while our request is using it, our request is cancelled. A wrong
ssh PIN is reported with the tries left.

## Decisions (the user's, with the review's adjustments marked ▲)

| Question | Decision |
|---|---|
| A program never lets go of the key | Cancel the waiting request at the limit (polkit 60 s, SSH 2 min, **total waiting time** ▲) with a notification naming the program |
| When the waiting notification appears | After a 1.5 s grace |
| Several requests waiting | One notification per request, in queue order, labelled by place in line (`next in line`, `2nd in line` ▲) |
| How to cancel a waiting request | ▲ **Click the notification.** Omarchy draws no notification buttons; a click runs one command. Waiting notifications are `critical` so they stay up for the whole wait |
| Naming the program | Friendly name, the real one where it helps; unknown programs as `name (pid N)` |
| Architecture | A read-only root PAM waiter that **obeys** the polkit entry's state (▲ one decider); the polkit card plugin, through a companion process, owns entries, state, visibility, notifications and cancel |
| A program takes the key mid-request | Cancel our request, close the card, notify; no automatic retry. ▲ Only while our request is actually using the key, and ▲ only for programs that really use it (a libfido2 program politely waiting for the lock is "waiting", not "using") |
| Which programs count | Any process using the key; detection is generic, names are display only |
| Quickshell's overlapping-request bug | ▲ The local queue patch (handoff `2026-10-05-quickshell-polkit-queue-patch.md`; built as `quickshell 0.3.1-1.1`, 2026-10-06) is a **prerequisite**: `install.py --system` refuses on an unpatched Quickshell, and `--check` warns when an official update replaced the patched build (cards then stop hiding). Nothing goes upstream |

## Facts this design rests on (verified by the reviews)

- Quickshell 0.3.1 starts the PAM session (and its helper and our waiter) **before** QML hears of
  the request; `authenticationRequestStarted` fires once per request; a wrong password restarts the
  session on the **same** `AuthRequest`, so `cookie` is stable; `cookie` is a QML property.
- polkit 127 runs helpers socket-activated as `polkit-agent-helper@<n>-<peer pid>-<uid>.service`;
  `<n>` is the socket's connection counter, `<peer pid>` the agent (our Quickshell), `<uid>` the
  agent's uid; the cookie travels inside the socket, invisible to /proc. The socket is mode 0666.
- `pam_exec` returns `PAM_SUCCESS` only for a clean exit 0; anything else (non-zero, signal,
  exec failure) is `PAM_SYSTEM_ERR`. Skipping `pam_u2f` can only lead to a password prompt; it
  never grants.
- A cancelled helper does not die (SIGPIPE ignored); its next prompt fails at once on the closed
  socket.
- libfido2 opens the device, then retries `flock(LOCK_EX|LOCK_NB)` for about 21 s: a polite waiter
  has the device open with no lock and no `/proc/locks` line. Device enumeration opens without a
  lock for milliseconds.
- Chromium-family browsers and Firefox open the key only while a WebAuthn request is pending.
- Omarchy notifications: no buttons; left click runs the `omarchy-exec-argv` hint or the `default`
  action; right click dismisses; non-critical toasts expire within 30 s; only the shell's IPC
  (`notifications dismiss <summary substring>`) removes a toast.
- `/etc/pam.d/polkit-1` is owned by no package; Omarchy's setup/remove scripts edit it with `sed`.

## Turn list (in memory: `/run/user/<uid>/omarchy-auth-prompts/turns/`, a tmpfs)

**Entries stay one JSON file per request**, ordered by ticket (`seq`; never renumbered; places in
line are computed at read time; the counter starts over when `/run/user` is cleared).

**Formats** (▲ compatible with a C1 process still running):

- `ssh` and `pkexec` entries stay **`v: 1`** and may carry new optional fields (C1's validator
  accepts extra keys). New: `owners` (pids and start times of our own processes that may use the
  key for this entry: the gate, the watchdog), `checking` (wrong-PIN check in progress, below).
- `polkit` entries are **`v: 2`** (a C1 process ignores them; see Upgrade):

```json
{"v": 2, "seq": 9, "kind": "polkit", "state": "waiting",
 "label": "Authorize running '/usr/bin/true'", "requester": "bash (pid 9120) in foot",
 "pid": 52110, "pid_start": 9012345, "agent": [11593, 3301], "links": 8,
 "helpers": [[52133, 9012399, 37]], "since": 1791300000.12, "deadline": 1791300060.12,
 "cancelled": false, "token": "auth-7f3a"}
```

- `pid`/`pid_start`: the companion. `agent`: our Quickshell's pid and start time. `links`: the
  `pkexec-queued` entry this request continues (at most one entry may link a given pkexec entry,
  claimed under `turns/.lock`, and only when the flow's message names the same program). `helpers`:
  pid, start time and connection counter of each helper claimed for this request. `since` and
  `deadline`: total waiting time. `token`: the notification's fixed summary token.
- **Liveness.** ssh/pkexec as C1. A polkit entry is live while its companion lives; once the request
  ends it becomes a **tombstone** (`state: "done"` or `cancelled: true`) and stays until every listed
  helper is dead (pid and start time), at most 30 s; any reader prunes dead tombstones. Tombstones
  never block anyone.

**External entries** are computed at read time from the key scan and never stored:

```json
{"kind": "external", "use": "lock" | "open" | "waiting", "pid": 4120, "comm": "brave", "name": "Brave"}
```

- `lock`: holds the libfido2 flock. `open`: has the device open, no lock, and is not a known
  libfido2 program (browsers, ykman, python-fido2, unknown). `waiting`: a known libfido2 program
  (`fido2-*`, `ssh-sk-helper`, `ssh-keygen`, `systemd-crypten`, polkit helpers, `sudo`/`login`
  hosting `pam_u2f`) with the device open and no lock: it is queueing on the lock. Opens shorter
  than one scan are ignored unless they persist to the next scan.
- **Ours, not external** (▲ by process tree): any live descendant of a queued ssh entry's pid; the
  pids in an entry's `owners`; the helpers listed in a live or tombstoned polkit entry. So the gate's
  and `yk-has-cred`'s `fido2-token -I` reads, ssh's helpers and a ProxyJump inner ssh belong to
  their ssh.
- A polkit helper of **another uid** is shown by its uid and is always `waiting`: it cannot use the
  key without the user's touch, so it never cancels anything.
- Unlisted polkit helpers of **our** agent count as busy for gates and `pkexec-queued` (C1's check,
  narrowed per helper ▲); listed ones are represented by their entry.

```
  key    Brave (brave, pid 4120) — has the key open, not queued
1 ssh    active   SSH login to ntw@office-tower-omarchy — claude (pid 4711) in foot
2 polkit waiting  Authorize running '/usr/bin/true' — bash (pid 9120) in foot
```

**Ready** (▲ one function in `turns.py`, used by every reader):

- A polkit entry's place is its link's ticket when it links one, else its own (▲ closes the
  pkexec → ssh → polkit deadlock).
- A polkit entry never waits for a `pkexec` entry, and a `pkexec` entry never takes its turn while
  a live polkit entry exists (Quickshell runs one flow at a time).
- Otherwise: ready when no live entry has an earlier place and there is no external entry with
  `use` `lock` or `open`. `waiting` externals queue on the lock behind whoever has it and do not
  block; they are named in the list.
- The count `N` in "Nth in line" counts queued requests only; externals are named, not counted.

## PAM waiter (`auth-turn-pam`, root, read-only; ▲ obeys, does not decide)

```
auth  [success=1 default=ignore]  pam_exec.so quiet quiet_log /usr/local/lib/omarchy-auth-prompts/bin/auth-turn-pam
auth  sufficient                  pam_u2f.so cue authfile=/etc/fido2/fido2
auth  required                    pam_unix.so
```

- **Exit 1** (ignored, `pam_u2f` runs as today): its entry's `state` is `turn`, or any fallback.
- **Exit 0** (skip `pam_u2f`; the socket is closed, so `pam_unix` fails at once): its entry is
  `cancelled`, or a tombstone, or it is not the newest helper of its entry (an orphan left by a
  wrong password or an identity switch), **and** the match is unique. Exit 0 is reachable from one
  line, `os._exit(0)`, after re-checking; `main` is wrapped so every exception or return path ends
  in `os._exit(1)`. Nothing is imported from `fido-wait-free`'s exit-0 code.
- **Missing, crashing, killed, SIGALRM** (default action, no handler): `PAM_SYSTEM_ERR`, ignored.

Loop, every 100 ms, reading only its entry (the companion decides):

1. Find the agent uid from its own cgroup (`polkit-agent-helper@…-<uid>.service`; ▲ not
   `PAM_USER`). Open `/run/user/<uid>/omarchy-auth-prompts` and `turns` with
   `O_DIRECTORY|O_NOFOLLOW`, require owner `<uid>` and mode `0700`; list and open entries
   relative to the directory fd (`scandir`, `openat` with `O_NOFOLLOW|O_NONBLOCK`), regular files
   owned by `<uid>` with one link, at most 4 KiB each and 256 entries; anything else: fallback.
2. Find the entry whose `helpers` lists its parent helper (pid, start time).
3. Obey: `turn` → exit 1; `cancelled`/tombstone/orphan → exit 0; `waiting` → poll again.
4. **Safety check before exit 1**: if the scan (root sees every process) finds a lock-free opener of
   the key that the user-side scan cannot see, wait for it to go, at most 2 s (today's
   `fido-wait-free` bound).
5. **Fallbacks → exit 1**, all of which keep today's behaviour: no companion process of our agent
   alive (shell down, old plugin) after 2 s; an entry seen and then missing (▲ treated as tombstone →
   exit 0 only if its tombstone is still readable, else exit 1); the PAM file no longer has
   `pam_u2f` directly after our line; `alarm(deadline - now + 15)` with the default action.

Installed root-owned in `/usr/local/lib/omarchy-auth-prompts/` with its own small module (not C1's
`TurnList`), run as `python3 -I`. Root never runs a file the user can edit.

## polkit side: card plugin and companion

**Visibility follows PAM (▲ invariant):** any PAM conversation event on the flow (`request`,
`showInfo`, `showError`, `isResponseRequired`) shows the card at once, whatever the companion says,
and tells the companion (`pam\n` on stdin) so its state becomes `turn`. PAM only speaks after the
waiter has released or skipped `pam_u2f`, so the key can never prompt behind a hidden card.

Per request, from `beginFlow` (which since `723039a` runs once per flow object, on `flowChanged`
or `authenticationRequestStarted`, whichever comes first; see
`handoffs/2026-10-06-polkit-dialog-flow-change-guard.md`), and, ▲ at plugin load, for a flow already
active, `ntw.polkit` starts one companion **per cookie**: only if no companion is running for that
cookie, tied to that flow object, never ended by `flowChanged`: `auth-turn polkit-session` with the cookie and label as its first stdin line (▲ not
argv). The companion:

- registers the entry; claims helpers by unit instance name (peer pid = our Quickshell, uid ours,
  connection counter above a high-water mark advanced under `turns/.lock`), the newest being
  current; records `since`/`deadline`;
- **decides** `state` (`waiting` / `turn`) with the ready function, and the safety rule that the
  companion never hides the card unless the waiter is installed (the `pam_exec` line is in the
  world-readable `/etc/pam.d/polkit-1`) and running (its helper claimed); otherwise it reports
  `turn` at once;
- prints one JSON line per change: `{"state": "waiting"|"turn"|"cancelled"|"done", "place": 2,
  "blockedBy": "Brave (brave, pid 4120)", "waitedMs": 1800, "reason": "…"}`;
- after 1.5 s of `waiting`, posts the notification (below); updates it in place; dismisses it on
  `turn`, at the end, or at cancel;
- **cancel** (stdin `cancel`, from Escape, a notification click via `auth-turn cancel`, the lock
  screen, the limit): asks the card to cancel the flow, then (▲ order) writes `cancelled: true`;
- at the deadline: cancel, notify `Authorization cancelled: Brave had your security key for 60 s`
  (label in the body), log it;
- **mid-request** (▲ narrowed): while one of our helpers holds or has the key open, an external
  `lock` or `open` user appearing cancels the request: `Authorization cancelled: Brave opened your
  security key — run it again when Brave is done`. Once `pam_u2f` is over (the card shows a password
  prompt) external users no longer cancel;
- a polkit-side cancel from the client (D-Bus timeout, e.g. `systemctl` after 25 s) is an end, not
  a limit: dismiss silently;
- ends when stdin closes or on SIGTERM (▲ handled): marks the entry a tombstone, dismisses its
  toast; a successor at startup prunes stale entries and dismisses stale tokens. A SIGKILL (plugin
  reload) leaves a tombstone that readers prune.

The card:

- `waiting`: no window (no layer, scrim, focus or keyboard grab). The lock-screen check (▲) runs
  while `polkitAgent.isActive`, not only while the card is visible.
- `turn`: the card as today, queue line under it. ▲ **Input guard** after a wait longer than 1 s:
  keys are ignored for 400 ms and the field is cleared when the guard ends, so typing meant for
  another window never lands in the card.
- No companion (not installed, failed): today's behaviour.

## SSH side

**Gate** (`Match exec`, before the key is read) waits until ready, recording itself and (later) the
watchdog in its entry's `owners`:

- terminal: `auth-turn: ssh ntw@office-tower-omarchy waits: security key in use by Brave`;
  `pkexec-queued` prints the same kind of line (▲) `pkexec-queued: waiting: security key in use by
  Brave (Ctrl-C to cancel)`;
- notification after 1.5 s (below); a click runs `auth-turn cancel`, which stops that ssh
  (`auth-turn: cancelled`) only if the entry is still `waiting` (pid and start time checked);
- at the limit (2 min total): stop the ssh, notify `SSH login cancelled: Brave had your security
  key for 2 min`.

**Watchdog**, during the turn: an external `lock` or `open` user appearing while our ssh is using
the key (any time from the turn to the release) stops the ssh and its helpers, the card closes, the
terminal shows `auth-turn: cancelled: security key taken by Brave`, and a notification names the
program. ▲ A blocking connect pauses the grace timer (as an open prompt does), within the cap, so a
slow tailnet wake-up does not release the turn before the key is used.

**Wrong PIN** (▲ inside the turn): when the ssh ends after a PIN answer, the watchdog keeps the
entry alive with `checking: true` (its own pid in `owners`), reads the tries again
(`fido2-token -I`), compares the plug identity with the gate's reading (same key, else skip), then
releases. A drop gives `Wrong PIN for your security key: 7 tries left` (replug reminder at 3 or
fewer). polkit gets the same once C3 adds a polkit PIN.

**Scan triggers** (▲): the companion and the watchdog add an inotify watch (`IN_OPEN|IN_CLOSE`) on
each FIDO hidraw node (no device open; the user has an ACL) to scan at once on any open, on top of
the periodic scan.

## Notifications and names

- Posted with `omarchy-notification-send -p -u critical -r <id>` (critical: no expiry, shown in Do
  Not Disturb), `--exec auth-turn cancel --seq N --start <pid_start>` for waiting ones, the entry's
  fixed `token` in the summary (dismissed with `omarchy-shell notifications dismiss <token>`).
  Results (limit, mid-request, wrong PIN) are normal urgency.
- Wording:
  - waiting: summary `Authorization waiting · 2nd in line` / `SSH login waiting · next in line`;
    body `Authorize running '/usr/bin/true' — your security key is in use by Brave. Finish or close
    Brave's security-key window. Click to cancel.`
  - limit: `Authorization cancelled: Brave had your security key for 60 s`
  - mid-request: `… cancelled: Brave opened your security key — run it again when Brave is done`
- One notifier (C1's `events`), every limit and mid-request cancel logged in
  `~/.local/state/omarchy-auth-prompts/events.log`.
- One name table (`lib/names.py`, JS twin in each card model), matching **truncated** comms:
  `brave` → Brave, `chrome` → Google Chrome, `chromium` → Chromium, `firefox` → Firefox, `msedge` →
  Microsoft Edge, `vivaldi-bin` → Vivaldi, `ssh-sk-helper` → the login it serves, `fido2-token` and
  other `fido2-*`, `ssh-keygen`, `systemd-crypten` → systemd-cryptenroll, `polkit-agent-he` →
  polkit (with its uid when not ours), `ykman`. Unknown: `name (pid N)`.

## Failures

| Failure | Behaviour |
|---|---|
| Waiter missing, crashing, killed | `PAM_SYSTEM_ERR`, ignored: as today; the companion sees no claimed helper and reports `turn` |
| Shell down, old plugin, companion failed | Waiter: no companion of our agent → fallback, exit 1. Gate: unlisted helper → busy (C1) |
| Companion dies | Its entry becomes a tombstone; the waiter falls back; the card still follows PAM |
| A PAM message while `waiting` | Card shown at once (invariant) |
| Key scan cannot read something (user side) | Treated as free; the root waiter's safety check covers root-only openers |
| Notification cannot be sent | Logged; waiting, cancel (Escape once visible, Ctrl-C in a terminal) and limits do not depend on it |
| Runtime directory or entry wrong (owner, mode, links, size) | Waiter falls back (exit 1); gate fails open (C1) |
| PAM file edited (no `pam_u2f` right after our line, e.g. after `omarchy-remove-security-fido2`) | Waiter exits 1 at once; `install.py --system --check` reports it |

## Upgrade from C1

- ssh/pkexec entries stay `v: 1`, so a C1 gate or `pkexec-queued` still running reads them; C1
  processes ignore `v: 2` polkit entries, so `install.py` refuses (or waits) while C1 `auth-turn`
  processes are alive.
- The root waiter reads only `helpers`, `state`, `cancelled` and `deadline` of a polkit entry and
  ignores unknown fields, so a newer user side keeps working with an older waiter.

## Install

`install.py --system` through one `pkexec-queued`:

- **Preconditions** (refuse otherwise): the helper is socket-activated and not setuid; Quickshell is
  the locally patched build (queue fix); `/etc/pam.d/polkit-1` has exactly one `pam_u2f` line and a
  `pam_unix` line; our line is absent or exactly ours.
- Root-owned waiter under `/usr/local/lib/omarchy-auth-prompts/`; our line inserted directly above
  `pam_u2f` after a dry run and a backup; post-conditions (file not empty, `pam_unix` present, our
  line directly above `pam_u2f`).
- `uninstall --system` **removes our line** (not a backup restore, which would undo Omarchy's later
  edits) and the root files. `--check` reports drift. `sudo`'s PAM file is untouched.

## Testing

- Automated, in test mode: the ready function (including the pkexec → ssh → polkit and D-Bus
  interleavings as sequences, links, externals by `use`, ownership by process tree); the waiter's
  exits (every exception, signal and return path non-zero; only the unique cancel/tombstone/orphan
  path exits 0; dirfd-relative reads, symlink/FIFO/size/count refusals; cgroup uid); the companion
  (helper claiming by instance name and counter, tombstones, cancel order, deadline, mid-request
  narrowing, PAM-message override, SIGTERM, startup pruning); the gate and watchdog (owners, polite
  waiters, wrong-PIN inside the turn with plug identity, connect pause); notifications (critical,
  token, cancel by pid and start time); v1/v2 coexistence; names (truncated comms); QML models
  (input guard, states).
- Contact sheet: notification texts, the cancelled and interrupted cases.
- Live, with the user: `pamtester` against a throwaway PAM service copied from `polkit-1` before the
  real file changes (the skip on a cancelled request ends promptly); the patched Quickshell
  installed; real `pkexec` with Brave's security-key window open and closed, `fido2-token` taking
  the key mid-login, a notification click, the 60 s limit, a wrong PIN, a `systemctl` D-Bus request
  waiting past 25 s.

## To measure while planning

1. Conditional WebAuthn (passkey autofill) in Chrome and Firefox: does an open tab keep a USB key
   open? (Read-only scan plus inotify, nothing touches the key.)
2. Other openers on this machine during a normal day (Bitwarden, fwupd, Steam): the same survey.
3. The helper's start-to-claim time under load, against the 2 s fallback.

## Out of scope

C3 (an optional polkit PIN), the old tower and laptop (they adopt this through the same installer
once they have the patched Quickshell), sending anything upstream, `sudo`.

## Amendments v2.1 (from the plan's red team, 2026-10-06; the plan already follows them)

- A companion killed by SIGKILL or SIGTERM, or failing internally, leaves **no tombstone**: it
  reports `turn` (when it can) and its waiter falls back (exit 1). Only a request that really ended
  is tombstoned.
- The helper unit instance is `polkit-agent-helper@<n>-<socket cookie>-<peer pid>_<pidfd id>-<uid>.service`;
  helpers are ordered by (start time, `<n>`).
- A tombstoned request's helper that still holds the libfido2 lock blocks everyone, named "a
  cancelled authorization".
- libfido2 1.17 closes and reopens the device after winning the lock; a polite waiter across that
  reopen is still `waiting`.
- Do Not Disturb is bypassed by the notification app name `omarchy-action`, not by the urgency.
  Notifications are never replaced by id across shell restarts: a change is dismiss-by-token, then
  repost.
- The card is shown until the companion has claimed its helper **and** seen its waiter running; it
  may therefore show briefly and then hide (measured in the plan's survey task).
- `ready()` has a single head and cannot cycle; a `pkexec` entry is never eligible, and a locked
  one never blocks, while a polkit request is live.
- `pkexec-queued` exits 130 when cancelled from its waiting notification (without running pkexec).
- Ways back without polkit: `install.py rollback` (user side; the waiter then falls back), and as
  the emergency path `sudo /usr/bin/python3 -I /usr/local/lib/omarchy-auth-prompts/lib/system_apply.py uninstall`
  (a root-owned copy).
- A security key held in `ssh-agent` would make our own login's `ssh-sk-helper` look external; not
  used on this machine, documented as a limit.

## Amendment v2.2: fingerprint (approved by the user, 2026-10-07)

### A fingerprint reader for polkit (`pam_fprintd`)

Omarchy's fingerprint setup (`omarchy-setup-security-fingerprint`, migration `1784818437.sh`) puts a clamshell
gate and `pam_fprintd` at the top of `/etc/pam.d/polkit-1`:

```
auth  [success=1 default=ignore]  pam_exec.so quiet /usr/bin/omarchy-hw-laptop-closed
auth  sufficient                  pam_fprintd.so
auth  sufficient                  pam_u2f.so cue authfile=/etc/fido2/fido2      (when FIDO2 is set up too)
auth  required                    pam_unix.so
```

- With a reader set up, our waiter line goes **first**, above the clamshell gate, so a fingerprint request
  also waits its turn and is held back while another prompt or program has its turn.
- A cancelled request must skip every module that asks the user: our line becomes
  `[success=N default=ignore]` with N the number of lines of the shape below it (3 with gate + fprintd + u2f or
  u2f + gate + fprintd, 2 with gate + fprintd, 1 with u2f alone). The installer computes N.
- The shared PAM rule (`waiter_before_u2f`, renamed to fit) accepts exactly these known sequences after our
  line: `[gate, fprintd, u2f]`, `[u2f, gate, fprintd]` (FIDO2 set up after the reader, or the v2.4 key-first
  order), `[gate, fprintd]`, `[u2f]`, with N matching; comments and blank lines skipped;
  anything else (another module in between, a second copy of our line, an include, a different N) → the
  waiter falls back (exit 1) and cards never hide. `talker_first` no longer refuses `pam_fprintd` when it is
  part of a known sequence below our line; it still refuses any talker above our line.
- The installer's preconditions, dry run, backup, post-conditions and line-only uninstall apply unchanged;
  `pam_edit` recognises the four shapes and refuses others. Test samples: Omarchy's real fingerprint-only,
  FIDO2-only and fingerprint+FIDO2 files (built from its setup scripts).
- The card: waiting → no window; turn → the polkit card's existing fingerprint mode. Mid-request rules apply
  to the security key only (a reader is not a FIDO device); key scans ignore the reader.
- `install --system --check` reports which shape is installed.

### Security keys with a fingerprint sensor (e.g. YubiKey Bio)

- `fido2-token -I` reports `bioEnroll` in `options` and a number for `uv retries` on such keys. The gate's
  existing key reading records `bio: true` and `uv_retries` in the turn entry and in the per-plug state file
  (`pin-retries.json`, same plug identity rules).
- SSH card: when the reading says bio, the touch view says "Scan your finger on the key" (one key) and the tries
  line counts fingerprint tries ("N fingerprint tries left"); without bio, today's wording.
- polkit card: it never opens the key; the companion reads the per-plug state file for the plugged-in key's
  latest gate reading (same single-key rule as the tries line) and passes `bio` to the card; no reading →
  generic "Touch your security key".
- Not testable live on this machine (no bio key): covered by stub key readings and card model tests.

## Amendment v2.3: no show-then-hide flash (approved by the user, 2026-10-07)

Replaces the v2.1 line "the card is shown until the companion has claimed its helper and seen its waiter running; it
may therefore show briefly and then hide". The card now stays hidden (no window, no keyboard grab) for up to
**0.3 s** after a request starts while the companion confirms; then:
- confirmed waiting (measured ≈ 0.1 s) → it never appears;
- any PAM conversation event first → shown at once (the invariant is unchanged);
- no confirmation within 0.3 s (companion slow, missing, or the waiter not seen running) → shown, as before.
This is safe because the installer requires `pam_u2f … cue` (a key that wants a touch always sends a PAM message,
which shows the card) and pam_fprintd prompts through PAM too.

**2026-10-10 (approved by the user):** the hold-back is **1 s**, not 0.3 s. Live on a loaded machine (load average
6.5) the helper started at 0.15 s and its waiter was first seen at about 0.34 s, so the card showed and stayed (a
card that has appeared never hides). The PAM, `turn` and companion-exit events still show the card at once; 1 s is
only the backstop for a companion that has said nothing.

## Amendment v2.4: configurable key / fingerprint order (approved by the user, 2026-10-07)

- Setting: `~/.config/omarchy/shell.toml`, `[polkit] auth-order = "key-first" | "finger-first"`. Unset: the order
  in `/etc/pam.d/polkit-1` is left as it is.
- Applying it needs no password per change: `install --system` (when both a key and a reader are set up) installs a
  root-owned helper `/usr/local/lib/omarchy-auth-prompts/bin/auth-prompts-apply` and a polkit action
  `org.ntw.auth-prompts.apply` (policy file in `/usr/share/polkit-1/actions/`, `exec.path` = the helper,
  `allow_active` = yes, `allow_inactive`/`allow_any` = auth_admin); v2.6 adds `auth-prompts-pin-off` behind
  `org.ntw.auth-prompts.pin-off`. For the order the helper takes exactly `--order key-first|finger-first`; it reorders only the known lines (the `pam_u2f` line against the clamshell gate +
  `pam_fprintd` pair), rewrites our line's N, and keeps the installer's safety: refuse unknown shapes, temp + fsync +
  rename + dir fsync, a backup, post-conditions with restore. Any other argument or shape: exit non-zero, no change.
- Trigger: when the polkit plugin sees `auth-order` differ from the file's current order (`auth-turn pam-order`
  reads the world-readable file; v2.6: `auth-turn pam-settings`), it runs `pkexec <helper> --order <order>` once (no card: allow_active) and notifies the
  result; a failure is a notification, never a retry loop. `install --system --check` reports a mismatch.
- Uninstall removes our line, the helper and the policy file; it leaves the chosen order.
- The upstream idea (Omarchy owning the PAM files and rendering them from a profile, like authselect) is documented
  in `docs/proposals/omarchy-pam-profiles.md`, not built here.

## Amendment v2.5: C3 folded in — optional polkit PIN (approved by the user, 2026-10-07)

- Setting: `~/.config/omarchy/shell.toml`, `[polkit] security-key-pin = "required" | "off"`. Unset: the file is left
  as it is. "required" = `pinverification=1` on the `pam_u2f` line; the line stays `sufficient`, so the password
  stays the fallback (two-factor and key-only modes are out of scope).
- Applying it: the v2.4 helper becomes `auth-prompts-apply --order key-first|finger-first --pin required|off`
  (either option alone allowed; nothing else), behind the same polkit action (`allow_active` yes). v2.6 moves
  turning it off to `auth-prompts-pin-off` (`org.ntw.auth-prompts.pin-off`, auth_admin); `auth-prompts-apply`
  takes only `--pin required`. It adds or
  removes exactly the `pinverification=1` option on the `pam_u2f` line and changes nothing else on it; same safety
  as v2.4. The plugin applies a mismatch between `shell.toml` and the file once, never while a polkit request is
  active, and notifies the result.
- Refusal: turning the PIN on is refused (notification, no change) when the plugged-in key reports no PIN set
  (`clientPin` false in the key reading); the check uses the gate's or companion's latest reading of that plug.
- polkit card with a PIN: its existing PIN mode (key glyph, "Security key PIN"). At the request's turn, with exactly
  one FIDO key plugged in, the companion reads the key's tries (`fido2-token -I`, no PIN, no touch; safe because the
  request holds the turn) before reporting `turn`, and the card shows the tries line under the field, worded like the
  SSH card (warn at 3, critical at 1).
- Wrong PIN on polkit: when the flow fails after a PIN answer, the companion keeps the turn, re-reads the tries
  (same plug identity, else skip) and posts `Wrong PIN for your security key: N tries left` (+ the replug reminder at
  N <= 3), as the SSH watchdog does.
- Uninstall removes the helper and the policy; it leaves the file's PIN setting as it is.

## Amendment v2.6: helper authorization (controller rulings on the addendum's red-team review, 2026-10-07)

Replaces the v2.4/v2.5 single helper and action.

- **Split by security direction.** `org.ntw.auth-prompts.apply` (`allow_active` yes) runs `auth-prompts-apply`,
  which may only apply the order (`--order key-first|finger-first`) and turn the PIN **on** (`--pin required`).
  Its `--pin off` exits 2. `org.ntw.auth-prompts.pin-off` (`auth_admin` for any, inactive and active) runs a
  separate program, `auth-prompts-pin-off` (no arguments), the only way to turn the PIN off. The program
  pkexec ran (its realpath matched the action's `exec.path`) fixes what a run may do. No argument or
  environment is trusted. Each action's policy file is installed only while its helper could change something: `apply` needs an order to choose or a PIN to turn on, and `pin-off` is installed whenever the file has a single `sufficient` `pam_u2f` in a known shape (whether or not the PIN is on now, so an administrator can always turn it off).
- **The plugin never weakens anything.** It never runs `auth-prompts-pin-off`: with `security-key-pin = "off"`
  and the file requiring the PIN, it posts the admin command. Drift, meaning a PIN this shell turned on that is
  off again, gets a critical notification and is not re-applied silently (a shell restart applies the setting
  again).
- **Settings** are read from the user's own `~/.config/omarchy/shell.toml` only (`Color.userShellValues`),
  never from the theme-merged values.
- **Order and PIN are checked and applied independently.** Neither blocks the other. The PIN applies on a
  FIDO2-only file, which has no order.
- **No surprise admin card.** The plugin first asks `auth-turn pam-settings` (as the user: the world-readable
  PAM file, the helper's own refusals, and its policy and program installed). It runs `/usr/bin/pkexec` only
  when the helper would succeed. `auth-turn pam-settings` replaces `pam-order`.
- **A PIN refusal** (the key reports no PIN) is said once per plug and reading. It is re-checked while pending
  and at every request end, so a PIN set later is applied.
- **Helper safety:**
  - A root-only lock (`/var/lib/omarchy-auth-prompts/apply.lock`) covers read, check, write and re-check, in the
    helpers and the installer.
  - Temp files are unique, the restore failure is reported, and the newest 10 backups are kept.
  - Reads and writes are UTF-8.
  - The shapes require `pam_u2f` to be `auth sufficient`.
  - `auth-prompts-pin-off` refuses while a credential in the authfile carries `+pin`.
- **Wrong PIN, key first with a reader:** the fingerprint reader's message after a PIN answer also counts as
  "PAM moved on", so the companion re-reads the tries at once.

Wording change found live (2026-10-07, user): the waiting notification's body was too long, and Omarchy's toast cut off "Click to cancel". The body now starts with a short first line and puts the action last, after a line break: `Security key in use by Brave. Click to cancel.` / `Waiting for <blocker> to finish. Click to cancel.` / `Waiting for its turn. Click to cancel.`, then `\n` and the request's action (for example `Authorize running '/usr/bin/true'`). The browser/non-browser hint sentence (the `Finish or close Brave's security-key window.` wording quoted under Wording above) is dropped.
