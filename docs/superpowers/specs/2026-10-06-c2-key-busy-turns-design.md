# C2: polkit takes turns, and nothing prompts while another program has the key

Design, 2026-10-06. Builds on C1 (`2026-10-05-c1-ssh-turns-design.md`, branch `c1-ssh-turns`).
Earlier C2 notes: `2026-10-05-auth-prompt-queue-design.md` (superseded) and its review
`2026-10-05-auth-prompt-queue-review.md`, whose findings constrain this design.

## Goal

One rule for SSH logins and polkit requests: **a request shows no card, and takes no keyboard
grab, until it is its turn and no other program is using the security key.** While it waits, a
notification says what is waiting and who has the key, with a Cancel button. Programs outside our
queue that use the key (browsers, fido2 tools, an ungated ssh) appear in the turn list, so cards,
notifications and `auth-turn list` agree. If such a program takes the key in the middle of our
request, our request is cancelled. A wrong ssh PIN is reported with the tries left.

## Decisions (the user's)

| Question | Decision |
|---|---|
| A program never lets go of the key | Cancel the waiting request at the limit (polkit 60 s, SSH 2 min) with a notification naming the program |
| When the waiting notification appears | After a 1.5 s grace; a key freed sooner shows no notification |
| Several requests waiting | One notification per request, each with Cancel, labelled `1 of 2`, posted in queue order |
| Naming the program | Friendly name, the real one where it helps: `Brave (brave, pid 4120)`, `SSH login to ntw@host (ssh-sk-helper)`; unknown programs as `name (pid N)` |
| Architecture | A read-only root PAM waiter; the polkit card plugin (through a companion process) owns entries, visibility, notifications and Cancel |
| A program takes the key mid-request | Cancel our request at once, close the card, notify; no automatic retry |
| Which programs count | Any process using the key: lock holders and lock-free openers (every browser, not only Brave). Detection is generic; names are display only |

## Constraints carried from the earlier review

- The waiter runs inside `polkit-agent-helper@.service`: `ProtectSystem=strict`,
  `ProtectHome=read-only` (covers `/run/user`), `UMask=0077`. **It only reads.**
- `pam_exec` has no timeout of its own; keep `quiet` (else signal text reaches the dialog).
- A cancelled request's helper keeps running inside `pam_exec`; a wrong password restarts the PAM
  session (`AuthFlow::completed(false)` then `setupSession()`): a new helper, the same request.
  So the polkit turn is keyed to the request (polkit's `cookie`), not to one helper.
- Never `kill(pid, 0)` on root helpers (EPERM); liveness by `/proc/<pid>/stat` start time.
- `pam_exec` returns `PAM_SYSTEM_ERR` both when the command exits non-zero and when it cannot run.

## Turn list (in memory: `/run/user/<uid>/omarchy-auth-prompts/turns/`, a tmpfs)

**Entries stay one JSON file per request**, ordered by ticket (`seq`, from `turns/.seq`; never
renumbered; positions are computed at read time; the counter starts over when `/run/user` is
cleared at logout or reboot). Format version 2:

```json
{"v": 2, "seq": 9, "kind": "polkit", "state": "waiting",
 "label": "Authorize running '/usr/bin/true'", "requester": "bash (pid 9120) in foot",
 "pid": 52110, "pid_start": 9012345,
 "cookie": "1-a2f…", "helpers": [[52133, 9012399]], "links": [8], "cancelled": false}
```

- `kind`: `ssh`, `pkexec`, `polkit`. `pid`/`pid_start`: the process the entry lives with (the ssh;
  `pkexec-queued`; the polkit companion).
- `cookie`, `helpers` (pid and start time of each `polkit-agent-helper-1` serving the request,
  added as they appear, including after a wrong password), `cancelled`: polkit entries.
- `links`: the `pkexec-queued` entry this polkit entry continues; readers show one line per request.
- `pin_retries` stays (ssh). Readers accept v1 and v2 during the upgrade; writers write v2.
- Hygiene unchanged from C1: strict validation, atomic writes, size-capped no-follow reads, labels
  cleaned.

**External entries** are computed at read time from the key scan (`fido_locks`: `/proc/locks`
and processes with a FIDO `hidraw` node open) and never stored:

```json
{"kind": "external", "holds": "lock" | "open", "pid": 4120, "comm": "brave", "name": "Brave"}
```

Our own users are not external: an `ssh-sk-helper` under a queued ssh belongs to that ssh's entry;
a helper listed in a polkit entry belongs to it. External entries always come first: we cannot make
them wait.

```
  key    Brave (brave, pid 4120) — has the key open, not queued
1 ssh    active   SSH login to ntw@office-tower-omarchy — claude (pid 4711) in foot
2 polkit waiting  Authorize running '/usr/bin/true' — bash (pid 9120) in foot
```

**Ready** for a request means: no live entry with a lower ticket (other than entries it `links`:
a polkit request never waits behind its own `pkexec-queued` entry), and no external entry.

## PAM waiter (`auth-turn-pam`, root, read-only)

```
auth  [success=1 default=ignore]  pam_exec.so quiet /usr/local/lib/omarchy-auth-prompts/bin/auth-turn-pam
auth  sufficient                  pam_u2f.so cue authfile=/etc/fido2/fido2
auth  required                    pam_unix.so
```

- **Exit 1** when ready: ignored, `pam_u2f` runs as today.
- **Exit 0** when its entry is cancelled: `success=1` skips `pam_u2f` (the key is never touched for
  a dead request); `pam_unix` then fails with no dialog to answer it.
- **Missing, crashing, any error**: `PAM_SYSTEM_ERR`, ignored: today's behaviour. Every code path
  that is not a deliberate cancel ends in exit 1.

Loop, every 100–250 ms, never opening the key and never writing:

1. Resolve the user from `PAM_USER` (`pwd`); open `/run/user/<uid>/omarchy-auth-prompts` with
   `O_DIRECTORY|O_NOFOLLOW`; require owner `<uid>` and mode `0700`, else skip to the backstop.
2. Find the polkit entry whose `helpers` lists the waiter's parent (pid and start time).
3. Cancelled: exit 0. Ready: exit 1. Else keep waiting.
4. **Backstops**: no entry within 2 s (shell down, old plugin): today's `fido-wait-free` rule (up to
   2 s for no lock-free opener), then exit 1. Entry vanished: exit 1. `SIGALRM` at the limit plus
   15 s: exit 1.

Installed root-owned in `/usr/local/lib/omarchy-auth-prompts/` (code and the shared modules it
imports), entry in `bin/`. Root never runs a file the user can edit.

## polkit side: card plugin and companion

Per request, on `authenticationRequestStarted`, `ntw.polkit` starts
`auth-turn polkit-session --cookie <cookie> --label <label>` (user side, Python, tested). The
companion:

- registers the polkit entry (linking a `pkexec-queued` entry for the same `pkexec`), records helper
  processes as they appear (scan every 250 ms while the request lives), keeps `state` current;
- prints one JSON line per change on stdout:
  `{"state": "waiting"|"turn"|"cancelled", "position": 2, "of": 2, "blockedBy": "Brave (brave, pid 4120)", "waitedMs": 1800, "reason": "..."}`;
- reads `cancel` on stdin (Escape, the notification's Cancel, the lock screen); sets `cancelled`;
- posts and updates the waiting notification (after 1.5 s; `polkit request waiting (2 of 2):
  Authorize running '/usr/bin/true' — security key in use by Brave` [Cancel]); dismisses it at
  `turn`; Cancel from the notification arrives as `cancel`;
- at the limit (60 s waiting): cancels and notifies `pkexec /usr/bin/true cancelled: security key
  was in use by Brave for 60 s`;
- **mid-request**: after `turn`, keeps scanning; an external entry appearing cancels the request
  and notifies `… cancelled: Brave opened your security key`;
- ends when its stdin closes (request finished, or the shell died): removes the entry.

The card:

- `waiting`: **no window** (no layer, scrim, focus or keyboard grab).
- `turn`: the card as today; queue line `Next: …` under it like the SSH card.
- `cancelled` (by the companion: limit, mid-request): `flow.cancelAuthenticationRequest()`; card
  closes. A cancel by the user gives no notification (as today).
- No companion (old install, failed to start): today's behaviour.

Preview mode gains the waiting and cancelled states for the contact sheet (no companion runs in a
preview).

## SSH side

**Gate** (`Match exec`, before the key is read) waits until ready, with polkit entries now from the
turn list (C1's polkit-helper check stays as the fallback when no polkit entry exists):

- terminal: `auth-turn: ssh ntw@office-tower-omarchy waits: security key in use by Brave`;
- notification after 1.5 s: `SSH login waiting (1 of 2): ntw@office-tower-omarchy — security key in
  use by Brave` [Cancel]; Cancel stops that ssh (`auth-turn: cancelled`), no further notification;
- at the limit (2 min): stop the ssh, notify `SSH login to ntw@… cancelled: security key was in
  use by Brave for 2 min`.

**Watchdog**, during the turn: an external entry appearing (a lock taken in one of ssh's gaps, a
browser opening the device) stops the ssh and its `ssh-sk-helper`, the askpass card closes, the
terminal shows `auth-turn: cancelled: security key taken by fido2-token`, and a notification names
the program. The scan period (250 ms) is the detection delay.

**Wrong PIN**: when an ssh turn that had a PIN answer ends, the watchdog reads the key's PIN tries
again (`fido2-token -I`, after the ssh's helpers are gone, exactly one key plugged in). A drop gives
`Wrong PIN for your security key: 7 tries left` (with the replug reminder at 3 or fewer). polkit
gets the same once C3 adds a polkit PIN.

## Notifications and names

- One notifier (C1's `events`), used by the companion, the gate and the watchdog; each waiting
  notification is replaced in place by id, carries a Cancel action, and is dismissed when its
  request gets its turn or ends. Every cancel at a limit or mid-request is logged in
  `~/.local/state/omarchy-auth-prompts/events.log`.
- One name table (`lib/names.py` and its JS twin in each card model): `brave` → Brave, `chrome` →
  Google Chrome, `chromium` → Chromium, `firefox` → Firefox, `msedge` → Microsoft Edge, `vivaldi-bin`
  → Vivaldi, `ssh-sk-helper` → the login it serves (`SSH login to <label>`), `fido2-token` and the
  other `fido2-*` tools, `ssh-keygen`, `systemd-cryptenroll`, `polkit-agent-he` → polkit. Unknown:
  `name (pid N)`.

## Failures

| Failure | Behaviour |
|---|---|
| Waiter missing, crashing, buggy | `PAM_SYSTEM_ERR`, ignored: as today |
| Shell down, old plugin, companion did not start | Waiter: no entry in 2 s, `fido-wait-free` rule, then `pam_u2f`. Gate: C1's polkit-helper check |
| Companion dies mid-request | Its entry stops counting; waiter falls back; the request still works on screen |
| Key scan cannot read something | Treated as free (as C1) |
| Notification cannot be sent | Logged; waiting and cancelling do not depend on it |
| Runtime directory wrong (owner, mode, symlink) | Waiter ignores the turn list; gate fails open (as C1) |

## Install

`install.py --system` through one `pkexec-queued`: root-owned waiter and modules under
`/usr/local/lib/omarchy-auth-prompts/`; the one `pam_exec` line inserted directly above `pam_u2f`
in `/etc/pam.d/polkit-1`, after a dry run showing the change and a backup; refusal when the file is
not as expected (no `pam_u2f` line, our line present in another form). `uninstall --system`
restores the file and removes the root files. `sudo`'s PAM file is untouched. User-side pieces
install as in C1.

## Testing

- Automated, in test mode (no real key, PAM or desktop): the waiter's decisions (own entry, turn,
  free key, cancelled, backstops, exit codes); the companion's states and timing (grace, limit,
  mid-request cancel, stdin close); the gate's new wait and Cancel; external entries; names; the
  wrong-PIN check; v1/v2 entries; the new QML model functions.
- Contact sheet: tiles for the waiting notification text, the cancelled and interrupted cases.
- Live, with the user: `pamtester` against a throwaway PAM service copied from `polkit-1` before the
  real file changes; then real `pkexec` with Brave's security-key window open and closed,
  `fido2-token` taking the key mid-login, Cancel from a notification, the 60 s limit, a wrong PIN.

## To verify while planning (before relying on them)

1. A skipped `pam_u2f` on a cancelled request ends promptly, with no stray password prompt reaching
   a later dialog.
2. The polkit `cookie` stays the same across a wrong-password restart (expected: the same
   `AuthRequest`).
3. How Chrome, Chromium, Firefox and Edge open the key: only during a WebAuthn request, or longer
   (Brave: only while its window is up, measured 2026-09-20). The design does not depend on it;
   the limits and messages may.
4. Notification actions through the Omarchy shell (`actionsSupported: true`) from a Python process:
   `notify-send --action` with `--wait`, or the D-Bus call directly.
5. The waiter's helper match: the companion records a helper within 2 s of it starting.

## Out of scope

C3 (an optional polkit PIN), the old tower and laptop (they adopt this through the same
installer), the Quickshell queue patch (separate handoff), `sudo`.
