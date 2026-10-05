# C1: a shared turn list, gated from ssh's own config

Status: **design v3, awaiting the user's review** (2026-10-05). History: v1 (`2b475fc`, wrapper +
TOML) red-teamed → [`2026-10-05-c1-ssh-turns-review.md`](2026-10-05-c1-ssh-turns-review.md); v2
(`29275e9`, config gate) planned (`182744f`) and the plan red-teamed (three reviews, summarised in
"What v3 changes" below). Earlier context:
[`2026-10-05-auth-prompt-queue-review.md`](2026-10-05-auth-prompt-queue-review.md).

Project C: **C1** (this, user-level only, no PAM), **C2** (polkit side: read-only PAM waiter, the
polkit dialog's queue states, and the installer's `--system` mode), **C3** (optional polkit PIN).

## Goal

1. Security-key SSH logins (from **any** ssh-based tool) and `pkexec-queued` requests take
   **one turn at a time**, in arrival order; never two live prompts; nothing silently lost.
2. **Works with however the user has set up ssh** (any route, key layout, PIN optional or
   required, agents, enterprise brokers). Footprint in `~/.ssh/config`: **one `Include` line**;
   nothing in it overrides a user setting.
3. PIN tries on the SSH PIN card; a notice when the key's PIN needs a replug.
4. **Installed as a release, never run from the working tree**; uninstall restores exactly what
   was there before.

Out of C1: polkit requests that bypass `pkexec-queued` (C2), the polkit dialog (C2), a polkit PIN
(C3), `authorized_keys`/CAs on servers (`plans/ssh-login-keys.md`).

## Decisions carried in

| Topic | Decision |
|---|---|
| Waiting prompts | Show nothing; the live card shows `Next: …`, `+N more` |
| Escape | Cancels the live prompt only, no notification |
| Notifications | Timeouts and system cancels only, naming the action and who asked |
| SSH waiting for a turn | Up to 2 min, then the login is stopped with a notification |
| Names | Runtime `/run/user/<uid>/omarchy-auth-prompts/`, state `~/.local/state/omarchy-auth-prompts/`, install `~/.local/share/omarchy-auth-prompts/` |
| Language | Stdlib Python at `/usr/bin/python3 -I`; QML dialogs; strict gate; bash only for thin wrappers |

## What v3 changes (from the plan's red team)

1. **A prompt pauses the watchdog.** ssh signs once without a PIN (`ssh-sk-helper` #1), asks for
   the PIN with **no helper running**, then signs again (#2). v2's 2 s idle rule released the turn
   mid-PIN, and its terminal-read pause missed the dialog (ssh waits in `anon_pipe_read` on the
   askpass child, not `wait_woken`). Measured: tty host-key question `wait_woken`; askpass
   question `anon_pipe_read`; running session `poll_schedule_timeout`.
2. **An absolute cap** so an abandoned question cannot hold the turn forever; the kill cap is
   measured from the first key use, so a slow human does not eat it.
3. **Test mode**: tests never read the real key, never notify the desktop, never write the real
   state log; override variables work **only** in test mode.
4. **The replug notice compares across turns** (ssh tries a PIN once per login, so the count never
   drops by 3 inside one turn).
5. **ControlMaster check by the resolved socket**, not `ssh -O check` (which dropped the user's
   `-F`/`-o`/`-S` and failed its own integration test).
6. **Plain text on cards**, Unicode format characters stripped, prompts cleaned.
7. **A real installer** with a manifest, backups, rollback and a staged ssh-config step;
   development happens in a git worktree, and live tools only change through the installer.
8. Smaller: options after the destination (`ssh host -G`) short-circuit; the Match line runs
   under `/bin/sh` (not the user's `$SHELL`); Ctrl-C in the gate is caught; the lock is taken
   with a deadline (fail open); one `/proc` scan per poll, waiters poll at 250 ms; a crash after
   registering removes the entry; `pkexec-queued` gives up (75) only on a real timeout.

## How ssh is gated

The installer adds one line near the top of `~/.ssh/config` (staged, see Installer):

```
Include ~/.ssh/omarchy-auth-prompts.conf
```

which contains one block that **never matches**, so it applies no settings:

```
Match !tagged no-auth-turn exec "/bin/sh -c 'test -x \"$0\" && exec \"$0\" ssh-gate \"$1\" \"$2\" \"$3\"; exit 1' <AUTH_TURN> '%r@%h' '%n' '%p'"
```

(`<AUTH_TURN>` is the installed launcher's absolute path. ssh runs `exec` lines with `$SHELL -c`;
the explicit `/bin/sh -c` keeps fish/nu users working.)

- Measured on OpenSSH 10.5: it runs **once per connection** (twice with `CanonicalizeHostname`
  or `Match final`), the gate's parent is ssh itself, and ssh **waits** for it (no timeout).
- **Uninstalled tool**: the `test` fails, the block does not match, ssh behaves as without it.
- **Opting a host out**: `Tag no-auth-turn` in a `Host` block **placed before** the `Include`
  (a `Tag` set later in the file is not seen by this first-pass block — measured), or
  `ssh -P no-auth-turn`. Not needed for correctness.
- **Existing setups untouched**: key selection (`Match exec yk-has-cred`), ControlMaster,
  ProxyJump, agents, certificates, `LocalCommand`.

### `auth-turn ssh-gate` (always exits 1)

1. **Find its ssh**: nearest ancestor whose comm is `ssh` (normally the direct parent).
2. **Short-circuit** (exit at once) when that ssh never authenticates: `-G`, `-O`, `-V`, `-Q`
   anywhere in its options — including options **after the destination**, which ssh re-parses;
   when an entry for this ssh pid already exists (second parse); or when an **ancestor** ssh holds
   a live turn (ProxyJump's inner `ssh -W` shares it; measured: inner ssh is a direct child).
3. **Resolve** with `ssh -G <the ssh's own argv>` (safe: the gate and `yk-has-cred` short-circuit
   on `-G`). First-pass `%r`/`%p` are not final (measured: `ntw@lab`, port 22 vs real 22931), so
   the label is `user@hostname` from `-G`, falling back to `%r@%h`.
4. **ControlMaster**: if `-G` gives a `controlpath` and that Unix socket accepts a connection,
   the ssh will be a mux client and never authenticate: exit without a turn.
5. **Register** a `kind: ssh` entry (pid and start time of that ssh; label; requester = ssh's
   parent chain) and **wait** (poll 250 ms, lock not held while sleeping) until no earlier live
   entry, no live polkit helper of this user, and no live `ssh-sk-helper` of this user outside
   this ssh's tree. **2 min** → remove the entry, notify, `SIGTERM` the ssh with a stderr message.
6. Inside the turn: with exactly one FIDO device (sysfs count), read `pin retries` with one
   locking `fido2-token -I` into the entry, and compare with the last count recorded for that
   device's current plug-in (see Replug notice).
7. Start the watchdog (detached, own session, stdio to `/dev/null`), exit 1.

Any exception after step 5's register removes the entry before exiting; any exception at all
exits 1. `KeyboardInterrupt` is caught too.

### Watchdog

Observes, every 100 ms, from **one `/proc` scan**: whether the ssh lives; its live
`ssh-sk-helper` descendants; whether a **prompt is open** — the ssh has a live child that is
neither `ssh-sk-helper` nor `ssh` (the askpass), or ssh's `wchan` is a terminal read
(`n_tty_read`, `wait_woken`).

Releases the turn (removes the entry) at the first of:

- ssh exits;
- **key use is over**: a helper was seen, none runs now, no prompt is open, for **2 s**;
- **grace**: no helper ever seen, no prompt open, for **10 s** of accumulated time (a host that
  never uses a security key, a mux client that slipped past step 4);
- **absolute cap**: **10 min** since the turn started, whatever the state (an abandoned question).

Kills (helpers, then ssh; SIGTERM then SIGKILL) and notifies when a helper has been running
for more than **3 min** since the **first** helper appeared (an untouched key, a stuck server).
Timers do not run while a prompt is open, except the absolute cap.

The watchdog's own failure (crash, kill) removes the entry in a `finally`; at worst the entry
dies with the ssh.

### Replug notice

Three wrong PINs in a row block the key's PIN until it is unplugged (CTAP2 `PIN_AUTH_BLOCKED`),
but ssh tries one PIN per login and reports the block only as a generic error. So the gate keeps
the last `pin retries` per device in `~/.local/state/omarchy-auth-prompts/pin-retries.json`, keyed
by the device's sysfs path **and** its plug-in identity (USB devpath + the device's sysfs `busnum`/
`devnum`, which change on replug). When a turn reads a count 3 or more below the recorded one for
the same plug-in, it notifies: "Unplug and replug the security key". Counts are only read inside a
turn, only with exactly one FIDO device.

## The turn list

`/run/user/<uid>/omarchy-auth-prompts/turns/` (`0700`).

- **Lock and order**: `flock` on `turns/.lock` taken **non-blocking with retries up to 2 s**,
  then fail open (gate: no turn; pkexec-queued: plain flock). Order: counter in `.seq` (temp +
  rename; recovered as max entry seq + 1). Never sleep while holding the lock.
- **Entry** `turns/<seq>.json` (temp `.tmp-<pid>` + rename): `v, seq, kind (ssh|pkexec), state
  (waiting|active|locked), label, requester, pid, pid_start, pin_retries?`.
- **Liveness**: process alive with the same start time and not a zombie. A `pkexec` entry in
  `locked` state lives while a **holder** (not a waiter) FLOCK on `pkexec.lock`'s inode exists.
- **Safe reads**: `O_NOFOLLOW|O_NONBLOCK`, regular file, ≤ 4 KiB, parse errors ignored.
- **Text hygiene** everywhere text is stored or shown: control characters and Unicode format
  characters (category `Cf`: bidi, zero-width) removed, whitespace collapsed, ≤ 120 characters;
  markup-escaped for notifications; QML always `Text.PlainText`.

## `pkexec-queued`

Registers `kind: pkexec` (pid `$$`, label the command), waits via `auth-turn wait`, takes
`pkexec.lock`, marks `locked`, `exec pkexec`. **Exit 75 only when `wait` returns 75** (a real
timeout); any other failure of `auth-turn` (missing, traceback, bad arguments) releases the entry
if any and falls back to today's plain `flock`. The lock lives in the same runtime dir as the turn
list.

## Askpass and the SSH dialog

- Session `SSH_ASKPASS` (installer, optional; `SSH_ASKPASS_REQUIRE` unset): terminals still
  prompt in the terminal; tty-less ssh uses the dialog; other programs' askpass prompts get text
  mode.
- Display only. Label, root warning and PIN tries come from **its parent ssh's turn entry**; with
  no matching entry: "unverified host", the warning box reads "UNVERIFIED SSH PROMPT", no tries.
  (A ProxyJump hop's inner ssh has no entry of its own: its prompts show as unverified — accepted,
  documented.)
- **PIN mode only** for `^Enter PIN for (ED25519|ECDSA)-SK key .+: $`; any `(user@host) …`
  server prompt is text prefixed "Server asks:"; every prompt is cleaned before display.
- PIN tries line: 4+ `8 PIN tries left` (muted), 2–3 `Only 3 PIN tries left` (error colour), 1
  `Last try: wrong PIN erases key's logins` (error, bold); unknown or 2+ keys → none.
- Queue line: `auth-turn list --json` every 1 s while the card is open.
- FIFO under `…/omarchy-auth-prompts/ssh-askpass/`; the plugin accepts only that directory and
  the askpass's own name pattern.

## Test mode

Active only when `OMARCHY_AUTH_PROMPTS_TEST=1` **and** `OMARCHY_AUTH_PROMPTS_RUNTIME` points
outside `/run/user/`. Then and only then are honoured: the runtime and state directory overrides,
the timing overrides, the gate's registration log, and stub paths for `fido2-token`, the
notifier and `omarchy-shell`. In test mode, if no stubs are given, key reads return "unknown" and
notifications are skipped. Outside test mode all of these are ignored, so a leaked variable cannot
split the queue, change timings or write to arbitrary files. `make test` sets test mode; the
integration test also sets `HOME` to a temp dir and a short ControlPath directory under `/tmp`.

## Installer (`install.py`)

Stdlib Python in the repo; `make install`, `make uninstall`; subcommands `install`, `uninstall`,
`rollback`, `status`, plus opt-in steps.

- **Release copy**: `~/.local/share/omarchy-auth-prompts/releases/<version>/` (`git describe
  --dirty --always`; a dirty tree is refused unless `--allow-dirty`), containing `lib/`, the
  helpers from `polkit-dialog/`, entry scripts, and the ssh conf template. Byte-compiled at
  install (`compileall`). `~/.local/share/omarchy-auth-prompts/current` names the active release
  (a file, not a link).
- **Launchers** in `~/.local/bin` (`auth-turn`, `omarchy-ssh-askpass`, `pkexec-queued`,
  `yk-has-cred`, `yk-ssh`): small generated scripts that exec the current release's entry point.
  **Plugins**: real copies of `polkit-dialog/` (QML, JS, helper scripts, manifest) and
  `ssh-askpass/plugin/` into `~/.config/omarchy/plugins/ntw.polkit` and `ntw.ssh-askpass`, whose
  helper scripts call the installed launchers by absolute path. No path points into the repo.
- **Staged and atomic**: build the release in a temp dir beside the target, verify (byte-compile,
  run each launcher's `--version`, run `auth-turn self-test` against a temp runtime dir), then
  rename into place, then swap launchers and plugin copies (each written to a temp name and
  renamed).
- **Manifest** `~/.local/share/omarchy-auth-prompts/manifest.json`: every file installed with its
  hash, and every file it **replaced** with a backup in
  `~/.local/share/omarchy-auth-prompts/backups/<timestamp>/`. `uninstall` restores the backups
  (the bash `yk-has-cred`, the previous plugin copies, the previous `pkexec-queued`, ssh config
  and env file) and removes only files whose hash still matches what it installed (a hand-edited
  file is kept and reported). `rollback` re-activates the previous release. `status` reports the
  release, drift and the opt-in steps' state.
- **Opt-in steps**, each separate, each refusable:
  - `--ssh-config`: refused unless the **gate dry run** passes: a temp config with the `Include`
    plus the user's real config included **after** it, used with `ssh -G` and with an `ssh -O
    check` to a configured host (neither touches a key), showing the gate short-circuits and
    resolves labels. Then writes the `Include` line at the top: follows a symlinked
    `~/.ssh/config` to its target, writes a temp file and renames, keeps a backup, keeps mode
    `0600`. Removing it is a separate step (`uninstall --ssh-config`) that restores nothing else.
  - `--session-env`: writes `~/.config/uwsm/env.d/50-omarchy-auth-prompts` (needs a re-login).
  - `--compare-yk-has-cred`: runs the old and new `yk-has-cred` for every key file in
    `~/.ssh/yubikey-aaguids`, with the user present (each run is a locking `fido2-token -I`), and
    shows the results side by side before the new one is activated.
- **Shell restart**: only when no `pkexec`, no `polkit-agent-helper-1`, and no `ntw.ssh-askpass`
  card is live; otherwise it prints "restart the shell later".
- **C2 later**: the same installer gains `--system` for the root-owned PAM pieces, run through
  `pkexec-queued`.

## Development and execution

All C1 work happens in a **git worktree** of this repo. The live machine changes only through
`install.py` in the final task, with the user present. Today's development symlinks
(`~/.local/bin/pkexec-queued`, `omarchy-ssh-askpass`, `yk-ssh`, the `ntw.ssh-askpass` plugin)
stay as they are until the installer replaces them (and records them as replaced, so uninstall
restores them).

## Events and notifications

Writers append to `~/.local/state/omarchy-auth-prompts/events.log` and send the notification
themselves (`omarchy-notification-send` by absolute path, detached). Kinds: `ssh-turn-timeout`,
`ssh-hard-cap`, `ssh-pin-blocked`, `pkexec-turn-timeout`. None for Escape.

## Failure handling

| Failure | Behaviour |
|---|---|
| Tool uninstalled / `auth-turn` broken | The Match block does not match (or the gate exits 1): ssh as today; `pkexec-queued` falls back to plain `flock` |
| Turn lock busy > 2 s | Fail open (no turn) |
| Runtime dir unusable | As today, no queue |
| Gate or watchdog crash | Entry removed; at worst it dies with the ssh |
| Prompt abandoned | Released at the 10 min absolute cap |
| Two FIDO devices | Queue as normal; no tries line; no replug inference |
| `fido2-token` missing | No tries line |
| sk key held in `ssh-agent` | The helper runs under the agent, not ssh: the turn ends on grace; documented |
| 12+ long non-key ssh sessions at once | Each releases after grace; none waits 2 min |

## Testing

Automated (`make test`, test mode only, no real key, no desktop notifications):

- `turns`: concurrent registration order, staleness (dead, reused pid, zombie, `locked` with only
  a waiter), safe reads, `.seq` recovery, lock deadline.
- Watchdog `decide()`: helper → prompt → helper keeps the turn (terminal and askpass); grace and
  idle paused while a prompt is open; absolute cap; kill cap from first helper; a real-process
  test of the kill.
- Gate: short-circuits (incl. options after the destination), second parse, ancestor sharing,
  ControlMaster by socket, label from `-G`, timeout stops the login, crash after register removes
  the entry.
- Integration against a localhost `sshd` (ordinary key, `HOME` and runtime in temp dirs, short
  ControlPath dir under `/tmp`, stubbed `fido2-token` and notifier): one turn per connection,
  `-G`/`-O`, ProxyJump sharing, ControlMaster takes no turn, `pkexec-queued` waits behind a held
  turn, prompt-in-askpass keeps the turn (a stub askpass that sleeps).
- `pkexec-queued`: as today plus waits behind ssh, falls back when `auth-turn` is missing or
  crashes, 75 only on timeout.
- Askpass and card: prompt classification, entry lookup, hygiene; JS model tests.
- Installer in a temp `HOME`: install, re-install, upgrade, rollback, uninstall restoring every
  backup, symlinked `~/.ssh/config`, refused `--ssh-config` when the dry run fails, drift report.
- `make gate` clean.

Live, with the user present, after `install.py install` (each prompt announced): slow PIN in the
terminal and in the dialog (turn held throughout); host-key question in the dialog; SSH live then
`pkexec-queued` (waits, `Next:` line); `pkexec-queued` live then ssh; a tagged host; git over ssh;
existing ControlMaster takes no turn; `--compare-yk-has-cred`; then `--ssh-config` and
`--session-env`; finally `uninstall` and `install` again to prove the round trip.

## Open questions

- Grace and idle timings on real tailnet logins: measured in the live tests.
- Exact `wchan` names on this kernel for a PIN prompt in a terminal (expected `wait_woken`).
