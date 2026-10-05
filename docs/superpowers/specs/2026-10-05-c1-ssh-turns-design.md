# C1: a shared turn list, gated from ssh's own config

Status: **design v2, awaiting the user's review** (2026-10-05). v1 (commit `2b475fc`, a `yk-ssh`
wrapper and a TOML config) was red-teamed; findings and what changed are in
[`2026-10-05-c1-ssh-turns-review.md`](2026-10-05-c1-ssh-turns-review.md). Earlier context:
[`2026-10-05-auth-prompt-queue-review.md`](2026-10-05-auth-prompt-queue-review.md).

Project C: **C1** (this, user-level only, no PAM), **C2** (polkit side: read-only PAM waiter and
the polkit dialog's queue states), **C3** (optional PIN for polkit).

## Goal

1. Security-key SSH logins (from **any** ssh-based tool) and `pkexec-queued` requests take
   **one turn at a time**, in arrival order; never two live prompts; nothing silently lost.
2. **Works with however the user has set up ssh**: any route (Tailscale, WireGuard, other VPNs,
   ProxyJump, ProxyCommand, LAN), any key layout (per-pair, one key everywhere, certificates),
   PIN optional or required, agents, enterprise brokers. Footprint in `~/.ssh/config`: **one
   `Include` line**; nothing in it overrides a user setting.
3. PIN tries on the SSH PIN card; a replug notice when the key's PIN is blocked until replug.

Out of C1: polkit requests that bypass `pkexec-queued` (C2), the polkit dialog (C2), a polkit PIN
(C3), installing `authorized_keys`/CAs on servers (`plans/ssh-login-keys.md`).

## Decisions carried in

| Topic | Decision |
|---|---|
| Waiting prompts | Show nothing; the live card shows `Next: …`, `+N more` |
| Escape | Cancels the live prompt only, no notification |
| Notifications | Timeouts and system cancels only, naming the action and who asked |
| SSH waiting for a turn | Up to 2 min, then the login is stopped with a notification |
| Names | Runtime `/run/user/<uid>/omarchy-auth-prompts/`, persistent `~/.local/state/omarchy-auth-prompts/` |
| Language | Stdlib Python at `/usr/bin/python3 -I`; QML dialogs; strict gate; bash only for thin wrappers |

## How ssh is gated

`install` adds one line near the top of `~/.ssh/config`:

```
Include ~/.ssh/omarchy-auth-prompts.conf
```

which contains one block that **never matches**, so it applies no settings; it exists to run the
gate during config parse, which happens before ssh touches any key:

```
Match !tagged no-auth-turn exec "test -x ~/.local/bin/auth-turn && exec ~/.local/bin/auth-turn ssh-gate '%r@%h' '%n' '%p'; exit 1"
```

- **Uninstalled tool**: the `test` fails, the block does not match, ssh behaves as without it.
- **Opting a host out** (Tailscale SSH, Teleport, cloud brokers, anything that never uses the
  key): `Tag no-auth-turn` in that host's block, or `ssh -P no-auth-turn`. Not needed for
  correctness: a host whose ssh never starts `ssh-sk-helper` releases its turn after a short grace.
- **Existing setups are untouched**: key selection (`Match exec yk-has-cred`, `IdentityFile`),
  ControlMaster, ProxyJump, agents, certificates, `LocalCommand`.

### `auth-turn ssh-gate` (always exits 1: "no match")

1. **Find its ssh**: walk parents to the nearest `ssh` process (Match exec runs under `sh -c`).
2. **Short-circuit and exit** when that ssh's `/proc/<pid>/cmdline` has `-G`, `-O`, `-V` or `-Q`;
   when an entry for this ssh pid already exists (config parsed twice: `final`, canonicalisation);
   or when an **ancestor** ssh holds a live turn (ProxyJump's inner `ssh -W` shares the outer
   turn).
3. **ControlMaster**: if ssh's `-O check` succeeds for the same destination (run as
   `ssh -O check -l <%r> -p <%p> <%n>`, recursion-safe because the inner gate exits at step 2),
   a mux client will not authenticate: exit without a turn.
4. **Register** a `kind: ssh` entry (pid = that ssh, its start time; label `%r@%h`; requester =
   ssh's parent chain) and **wait** for its turn: until no earlier live entry, no live polkit
   helper of this user (matched by `cmdline` `polkit-agent-helper-1` and its user argument), and
   no live `ssh-sk-helper` of this user outside this ssh's process tree. Poll every 100 ms
   without holding the lock. **2 min** → remove the entry, notify (action + requester), `SIGTERM`
   the ssh with a message on its stderr, exit.
5. **Inside the turn**: count FIDO devices from sysfs; with exactly one, read
   `fido2-token -I` (`pin retries:`) into the entry. Never `fido2-token -L`.
6. **Start the watchdog** (double-fork, `setsid`, stdio to `/dev/null`) and exit 1.

### Watchdog: releasing the turn

Watches the ssh pid and its `ssh-sk-helper` children (`/proc`, every 100 ms). Removes the entry
when the first of these happens:

- an `ssh-sk-helper` of this ssh existed and none has run for **2 s** (key use is over, whether
  authentication succeeded or not; ssh starts a new helper for each key operation);
- **10 s** pass after the turn started without any `ssh-sk-helper` (a host that does not use a
  security key, or a mux client that slipped past step 3). The grace pauses while ssh is blocked
  reading its terminal (`/proc/<pid>/wchan` in a tty read: a host-key or password question), so a
  slow human answer does not release the turn just before the key is used. Hosts known never to
  use the key (GitHub with an agent key, brokers) can be tagged `no-auth-turn` to skip even this;
- the ssh exits;
- the **hard cap**: 3 min after the turn started while a helper is still running (an untouched
  key, a stuck server). Then it kills that ssh's `ssh-sk-helper`s and the ssh, releases, and
  notifies.

With one FIDO device and a known count before the turn, a drop of 3 or more in `pin retries`
(read again after release) triggers the replug notice: "Unplug and replug the key before trying
again".

## The turn list

`/run/user/<uid>/omarchy-auth-prompts/turns/` (`0700`).

- **Lock and order**: an exclusive `flock` on `turns/.lock` around every register, state change
  and delete. Order is a counter in `.seq` (temp + rename; recovered as max entry seq + 1 if
  missing or corrupt). Never sleep while holding the lock. Display-only readers do not lock.
- **Entry** `turns/<seq>.json` (temp `.tmp-<pid>` + rename):

  ```json
  {"v": 1, "seq": 42, "kind": "ssh|pkexec", "state": "waiting|active|locked",
   "label": "root@office-tower-omarchy", "requester": "claude (pid 4711) in kitty",
   "pid": 5123, "pid_start": 98765, "pin_retries": 8}
  ```

- **Liveness**: `/proc/<pid>/stat` exists, start time (field 22, parsed after the last `)`)
  equals `pid_start`, state not `Z`. A `pkexec` entry in `locked` state is live only while some
  FLOCK on the inode of `pkexec.lock` exists (any pid: `flock(1)` holds it from a child).
  Otherwise stale: re-checked under the lock, then removed. Stale `.tmp-<pid>` files removed too.
- **Safe reads**: `O_RDONLY|O_NOFOLLOW|O_NONBLOCK`, regular file only, at most 4 KiB, parse
  errors ignored.
- **Text hygiene**: labels and requesters are stripped of control characters, markup-escaped,
  capped at 120 characters wherever shown.

## `pkexec-queued`

Registers `kind: pkexec` (`pid` = its own bash `$$`, which becomes pkexec; label = the command;
requester = its parent chain) via `auth-turn register`, waits via `auth-turn wait`, takes
`pkexec.lock` with `flock`, marks the entry `locked`, then `exec pkexec`. The entry dies when
pkexec's close-on-exec sweep drops the lock. If `auth-turn` is missing or fails, it falls back to
today's plain `flock`. Timeout unchanged (exit 75).

## Askpass and the SSH dialog

- `SSH_ASKPASS` points at `omarchy-ssh-askpass` (Python) **in the session environment**
  (`install` offers to add it to Omarchy's uwsm env); `SSH_ASKPASS_REQUIRE` stays unset, so ssh
  in a terminal still asks in the terminal and only tty-less ssh uses the dialog. Other programs
  that use `SSH_ASKPASS` (`ssh-add`, git without a terminal) get the text mode.
- The askpass is display-only. It finds **its parent ssh's turn entry** (pid and start time
  match) for the label, the root warning and PIN tries; without a matching entry it shows the
  prompt with "unverified" in place of the label and no tries line.
- **PIN mode only** for `^Enter PIN for (ED25519|ECDSA)-SK key .+: $`; any other prompt is shown
  as text, prefixed "Server asks:" when it carries ssh's `(user@host) ` server-prompt prefix.
- PIN tries line (from the agreed preview): 4+ `8 PIN tries left` (muted), 2–3
  `Only 3 PIN tries left` (error colour), 1 `Last try: wrong PIN erases key's logins` (error,
  bold), unknown or 2+ keys plugged in → no line.
- Queue line: the plugin runs `auth-turn list --json` on a 1 s timer only while its card is open.
- FIFO moves under `…/omarchy-auth-prompts/ssh-askpass/`; the plugin's reply-path check follows.

## Code layout

Flat stdlib modules in `lib/` (`turns.py`, `procs.py`, `requester.py`, `events.py`, `keys.py`,
plus `fido_locks.py` moved there with `polkit-dialog/fido_locks.py` left as a re-export);
entry points in `bin/` (`auth-turn`, `omarchy-ssh-askpass`, `pkexec-queued`, `yk-has-cred`
brought into the repo and switched to the sysfs count) that put their own `lib/` on `sys.path`.
`make install-user` symlinks `bin/*` into `~/.local/bin`, symlinks both plugins (replacing the
`ntw.polkit` copy, which `PluginRegistry` accepts), writes `~/.ssh/omarchy-auth-prompts.conf`,
and **asks** before adding the `Include` line and the session `SSH_ASKPASS`. `make
uninstall-user` reverses each step. No root; the `src/` package and root-owned install come with
C2.

## Events and notifications

Writers append to `~/.local/state/omarchy-auth-prompts/events.log` and send the notification
themselves (`omarchy-notification-send`, detached, absolute path). Kinds: `ssh-turn-timeout`,
`ssh-hard-cap`, `ssh-pin-blocked`, `pkexec-turn-timeout`. Each names the action and requester.
None for Escape.

## Failure handling

| Failure | Behaviour |
|---|---|
| Tool uninstalled / `auth-turn` broken | The Match block does not match (or the gate exits 1 on any exception): ssh as today |
| Runtime dir unusable | Gate and `pkexec-queued` behave as today (no queue); one warning per hour in the log |
| Watchdog dies | The entry dies with the ssh pid at the latest; the hard cap is lost for that login |
| Stale entries, temp files | Removed under the lock |
| Two FIDO devices | Queue as normal; no tries line; no replug inference |
| `fido2-token` missing | No tries line |

## Testing

Automated (`make test`), no security key:

- `turns`: concurrent registration from many processes keeps arrival order; staleness (dead,
  reused pid, zombie, `locked` without a FLOCK); safe reads (FIFO, symlink, oversize); `.seq`
  recovery; no sleeping under the lock.
- Gate and watchdog against fake processes in a fake `/proc` and real child processes named
  `ssh-sk-helper` (an executable copy under that name): release after helper idle, grace with no
  helper, hard cap kills the right processes, ancestor sharing, short-circuit flags.
- **Integration against a throwaway localhost `sshd`** (user-run, high port, ordinary ed25519
  key, temp config with the `Include`): the gate runs once per connection despite double parse;
  `-G`/`-O` short-circuit; ControlMaster second connection takes no turn; ProxyJump through a
  second localhost sshd shares the turn; turn released by grace; `pkexec-queued` (fake pkexec)
  waits behind a held SSH turn.
- Askpass: PIN-prompt regex (including a server prompt containing "PIN"), entry lookup by parent
  pid, text hygiene; plugin queue and tries text as pure JS functions.
- `make gate` clean.

Live, with the user: (1) `ssh old-tower` from a terminal (prompts in the terminal, turn taken and
released); (2) tty-less `ssh` (dialog with PIN tries); (3) SSH live, then `pkexec-queued`
(waits, `Next:` line, then goes live); (4) `pkexec-queued` live, then `ssh` (waits); (5) a tagged
`no-auth-turn` host; (6) git over ssh to a security-key host; (7) existing ControlMaster takes no
turn.

## Rollout

1. `lib/` + `fido_locks` move + shims; `yk-has-cred` into the repo with the sysfs count; gate
   green.
2. `turns`, `procs`, `requester`, `events`, `auth-turn` (`register`, `wait`, `list`, `ssh-gate`,
   watchdog) with tests, incl. the localhost-sshd integration.
3. `pkexec-queued` joins.
4. Python askpass and plugin changes; `make install-user`.
5. User runs the install (Include line, session `SSH_ASKPASS`); live tests 1–7.
6. Docs: README (setups, opting out, VPN/enterprise guidance, the `external`-login caveat),
   `machines/omarchy-main.md`, skills.

## Open questions

- Grace and idle timings (10 s, 2 s) against real logins over the tailnet: measure in live
  tests, adjust.
- Whether Omarchy's session picks up `SSH_ASKPASS` from uwsm env for apps started before the
  change (a re-login may be needed).
