# C1: a shared turn list, and a configurable SSH side

Status: **design, awaiting the user's review** (2026-10-05). Builds on the decisions in
[`2026-10-05-auth-prompt-queue-design.md`](2026-10-05-auth-prompt-queue-design.md) (superseded
mechanics, kept decisions) and the findings in
[`2026-10-05-auth-prompt-queue-review.md`](2026-10-05-auth-prompt-queue-review.md).

Project C is split: **C1** (this spec, user-level only, no PAM change), **C2** (the polkit side:
a read-only PAM waiter, the polkit dialog's queue states), **C3** (optional: a PIN for polkit).

## Goal

1. **One turn at a time between security-key SSH logins and `pkexec-queued` requests**, in arrival
   order, never two live prompts, nothing silently lost.
2. **An SSH side that works however the user configures logins**: any route (Tailscale,
   WireGuard, any VPN, LAN), and per host either a security key (PIN optional or required), a
   login handled by another tool (Tailscale SSH, Teleport, SSO-issued certificates, cloud
   brokers), or anything else.
3. **PIN tries shown** on the SSH PIN card, and the replug state.

Out of C1: polkit requests that do not come through `pkexec-queued` (D-Bus clients; C2), the
polkit dialog (C2), a PIN for polkit (C3), installing `authorized_keys`/CAs on servers (a setup
choice; see `plans/ssh-login-keys.md`).

## Decisions carried in

| Topic | Decision |
|---|---|
| Waiting prompts | Show nothing of their own; the live dialog shows `Next: …` and a count |
| Escape | Cancels the live prompt only, no notification; the next goes live |
| Notifications | Timeouts and system cancels only, naming the action **and who asked** |
| SSH behind polkit | Waits up to 2 min, then fails cleanly with a notification |
| SSH turn | Held from before ssh first reads the key until authentication completes |
| Names | Runtime `/run/user/<uid>/omarchy-auth-prompts/`, persistent `~/.local/state/omarchy-auth-prompts/`, config `~/.config/omarchy-auth-prompts/` |
| Language | Stdlib Python at `/usr/bin/python3` for logic; QML for dialogs; strict gate |
| Configurability | No assumed SSH setup; per-host config; VPN-agnostic |

## Facts the design rests on (verified in the review)

- ssh opens the key **before** asking for the PIN (`sshconnect2.c identity_sign` → `sk-usbhid.c
  sk_sign` → `sk_probe`): touch notice, open, PIN askpass, touch notice, open. The askpass cannot
  gate device access; gating happens **before ssh starts**.
- `Match exec` (here `yk-has-cred`, which runs `fido2-token -I`) runs while ssh parses its
  config, even for `ssh -G`. So nothing may run ssh, even `-G`, before the turn.
- `-o PermitLocalCommand=yes -o LocalCommand=…` runs **after authentication**, before
  `fork_postauth` and before the session: the release point.
- `pkexec` holds `pkexec-queued`'s lock exactly through authentication (close-on-exec sweep before
  `execv`).
- `fido2-token -L` opens devices **without** the libfido2 lock (the risky kind); `fido2-token -I`
  takes it.

## Units

| Unit | Kind | Purpose |
|---|---|---|
| `omarchy_auth_prompts/turns.py` | module | The only code that reads/writes `turns/`: register, release, ordered live entries, "is it my turn", wait with a deadline. Also derives **implicit turns** (below) |
| `omarchy_auth_prompts/config.py` | module | Loads and validates `config.toml` (`tomllib`); per-host lookup by ssh `Host`-style patterns |
| `omarchy_auth_prompts/keys.py` | module | FIDO devices from sysfs (via `fido_locks`), AAGUID and PIN retries from one `fido2-token -I` per device (inside the turn), key-file choice from config |
| `omarchy_auth_prompts/requester.py` | module | "Who asked": walk a pid's parents to `name (pid N) in <terminal/app>` |
| `omarchy_auth_prompts/events.py` | module | Append to `events.log`, send a notification (`omarchy-notification-send` by absolute path, detached) |
| `yk-ssh` | entry point (Python) | Replaces the bash wrapper: config → reachability → turn → key choice → run ssh with askpass and release hook |
| `auth-turn` | entry point (Python) | Small CLI over `turns.py` (`release <id>`, `list --json`, `wait …`) used by `LocalCommand`, `pkexec-queued` and the dialogs' watcher |
| `omarchy-ssh-askpass` | entry point (Python) | Replaces the bash askpass. Display only: PIN/text/touch through the plugin; FIFO reply unchanged |
| `pkexec-queued` | bash, updated | Registers a turn and waits for it before taking its lock |
| `ntw.ssh-askpass` plugin | QML | Queue line, PIN tries line, replug state; reads a watcher |
| `auth-turn-watch` | entry point (Python) | One long-running process per dialog: prints a JSON line when the turn list changes (QML cannot watch directories) |

Package code lives in `src/omarchy_auth_prompts/` (C1 introduces it). `fido_locks.py` moves into
the package; `polkit-dialog/fido_locks.py` and `security-key-status.py` become thin shims that
import it, so the installed `ntw.polkit` copy keeps working (the installer refreshes it).

## The turn list

`/run/user/<uid>/omarchy-auth-prompts/turns/`, created `0700`.

- **Lock and order.** Every register, release and "my turn?" check holds an exclusive `flock` on
  `turns/.lock`. Registering takes the next value of a counter in `turns/.seq` under that lock,
  so order is arrival order with no clock involved.
- **Entry** `turns/<seq>-<kind>.json`, written to a temp name and renamed, under the lock:

  ```json
  {"v": 1, "seq": 42, "kind": "ssh|pkexec", "label": "SSH root@office-tower-omarchy",
   "requester": "claude (pid 4711) in kitty", "pid": 5123, "pid_start": 98765,
   "created": 1791190000.1, "release": "exit|lock"}
  ```

- **Liveness.** Live while `/proc/<pid>/stat` exists, its start time (field 22, parsed after the
  last `)`) equals `pid_start`, and its state is not `Z`. `release: "lock"` entries (pkexec) are
  live only while that pid also holds `pkexec.lock` (seen in `/proc/locks`), because the pid
  survives `execv` into the root command. Anything else is stale and removed by whoever sees it,
  under the lock.
- **Reading safely.** Open with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK`, `fstat` must be a regular file,
  read at most 4 KiB, parse failures ignored.
- **Implicit turns** (not files): a live `polkit-agent-helper-1` process means "polkit is busy"
  (it covers polkit requests from anywhere, and orphaned helpers that still hold the key). They
  are ordered by process start time against entries' `created`. In C1 a security-key SSH login
  waits for them; nothing waits for SSH except `pkexec-queued` callers (C2 adds the PAM side).

## The configurable SSH side

### Config

`~/.config/omarchy-auth-prompts/config.toml`, optional. Without it, `yk-ssh` behaves like
today's: security key for every host, keys from `~/.ssh/yubikey-aaguids`.

```toml
[defaults]
connect_timeout = 10      # seconds; passed as ConnectTimeout
turn_timeout = 120        # seconds to wait for the turn, then give up with a notification

[keys]                    # AAGUID -> key file (any FIDO2 authenticator, not only YubiKeys)
"ff4dac45ede84ec2acedcf66103f4335" = "~/.ssh/id_ed25519_sk_yk1"
"d7781e5de35346aaafe23ca49f13332a" = "~/.ssh/id_ed25519_sk_yk2"

[[host]]
match = "old-tower office-tower-omarchy"   # ssh Host-style patterns
auth = "security-key"                      # security-key | external | plain
pin = "required"                           # required | optional (security-key only; advisory)
reach = { interface = "tailscale0" }       # optional pre-check: interface | tcp | command

[[host]]
match = "*.ts.net"
auth = "external"                          # another tool handles the login (Tailscale SSH, Teleport…)

[[host]]
match = "*.corp.example.com"
auth = "security-key"                      # SSO-issued certificate on an sk key: still a touch
# (CertificateFile lives in ~/.ssh/config, as usual)
```

- **Route** is ssh's business (`HostName` in `~/.ssh/config`); the config never names a VPN.
- `auth = "external"` and `"plain"`: `yk-ssh` runs ssh unchanged (no queue, no askpass).
  `external` is a login another system decides: Tailscale SSH (or another VPN's SSH), Teleport
  `tsh ssh`, AWS SSM, Cloudflare Access (`cloudflared` as `ProxyCommand`), Google OS Login, Azure
  AD SSH. `plain` is anything else ssh does itself without a security key: agents (1Password,
  Secretive, gpg-agent), ordinary keys, Kerberos/GSSAPI, passwords. The README warns that an
  `external` login is only as strong as that system's own sign-in.
- **Enterprise certificates** (Smallstep `step ssh login`, Vault SSH CA, Teleport, Okta):
  if the certificate is issued for an **sk key**, ssh still needs a touch at login, so the host
  is `security-key` (with `CertificateFile` in `~/.ssh/config`); if it wraps an ordinary key in an
  agent, it is `plain`. The browser sign-in that issues it may itself use the security key
  (WebAuthn); that is a lockless opener the queue cannot order, and the existing detection
  ("key in use by brave") still reports it.
- **Managed machines**: C1 is user-level only and degrades to today's behaviour when any part is
  missing (no config, no turn dir, no plugin), so it works where PAM and the shell are locked
  down, with fewer guarantees.
- `pin` is advisory: ssh asks for a PIN only when the key or server requires one; `yk-ssh` warns
  when a host marked `required` is about to be offered a touch-only key.
- `reach`: `interface = "<name>"` (operstate up), `tcp = true` (connect to the resolved address
  and port within 2 s), or `command = "…"` (exit 0). Runs **before** the turn; a failure ends with
  "route down" and never enters the queue.

### `yk-ssh` flow (security-key hosts)

1. Load config; find the host's entry from the destination argument (no `ssh -G` yet).
2. **ControlMaster shortcut:** resolve the destination with `ssh -G` **with the skip flag set**
   (so `Match exec yk-has-cred` exits at once and nothing reads the key), take its
   `controlpath`, and connect to that socket directly (as `yk-has-cred` does). If it answers, run
   ssh straight away: a mux client never authenticates. The same `ssh -G` gives `user@hostname`
   for the label.
3. Reachability check, if configured.
4. **Register** a `kind: ssh` turn (`pid` = this process, which later `exec`s ssh, so pid and
   start time carry over), then **wait** for it, honouring implicit polkit turns, up to
   `turn_timeout`. Timeout → release, event, notification, exit 75.
5. Inside the turn: list FIDO devices from sysfs; run `fido2-token -I` once per device (locking)
   to get AAGUID and PIN retries; pick the key file from `[keys]`.
6. `exec ssh` with: `-i <key> -o IdentitiesOnly=yes -o ConnectTimeout=… -o PermitLocalCommand=yes
   -o LocalCommand='<auth-turn> release <seq>'`, environment `SSH_ASKPASS` (the Python askpass),
   `SSH_ASKPASS_REQUIRE=force`, `OMARCHY_AUTH_LABEL=user@host`, `OMARCHY_AUTH_PIN_RETRIES=n`,
   `OMARCHY_AUTH_TURN=<seq>`, and an environment flag that makes `yk-has-cred` exit 1 at once
   (`Match exec` inherits the environment), so ssh's own config parse does not read the key.
7. The turn ends at whichever comes first: `LocalCommand` after authentication, ssh's exit
   (authentication failed, connection dropped), or `-f` backgrounding (the pid exits).

If the user's ssh config sets its own `LocalCommand`, `yk-ssh` chains it: the release runs first,
then theirs.

### Askpass

Display only. Modes as today (PIN, text, touch) through `ntw.ssh-askpass`; FIFO reply unchanged
but under `…/omarchy-auth-prompts/ssh-askpass/`. Adds: label from `OMARCHY_AUTH_LABEL`, PIN tries
from `OMARCHY_AUTH_PIN_RETRIES`, and the replug state when ssh reports the PIN is blocked for
this power cycle. Host-key questions arrive as text prompts and are shown as such.

### PIN tries line (agreed from the preview)

| Remaining | Text | Style |
|---|---|---|
| 4+ | `8 PIN tries left` | foreground, 0.66 |
| 2–3 | `Only 3 PIN tries left` | error colour |
| 1 | `Last try: wrong PIN erases key's logins` (fit to the card) | error colour, bold |
| blocked until replug | `Unplug and replug the key, then try again` | error colour |

Unknown count: no line. The count is read before the PIN is typed; after a wrong PIN, ssh
fails (it does not retry), so the next `yk-ssh` reads a fresh count.

## `pkexec-queued` in the turn list

Before taking `pkexec.lock`, it registers a `kind: pkexec` entry (`release: "lock"`, label = the
command, requester = its parent chain) via `auth-turn`, waits for its turn (honouring SSH entries
ahead of it), then takes the lock and `exec`s pkexec. The entry dies when pkexec's close-on-exec
sweep drops the lock at the start of the root command. Timeout behaviour unchanged (exit 75).

## Dialogs in C1

`ntw.ssh-askpass` only (the polkit dialog is C2):

- A watcher process (`auth-turn-watch`, `/usr/bin/python3 -I`, scanning every 100 ms in-process,
  printing only on change) feeds the plugin.
- Queue line under the card when anything waits behind the live SSH prompt:
  `Next: pkexec /usr/bin/true (claude, pid 4711) · Esc skips this one`, `+N more`.
- Waiting SSH logins show no window (only the live one has a card).

## Events and notifications

User-side writers (yk-ssh, pkexec-queued via auth-turn) append to
`~/.local/state/omarchy-auth-prompts/events.log` and send the notification themselves. Kinds in
C1: `ssh-turn-timeout`, `ssh-route-down`, `pkexec-turn-timeout`. Each names the action and the
requester. No notification for Escape.

## Failure handling

| Failure | Behaviour |
|---|---|
| Turn dir missing/unusable | `yk-ssh`/`pkexec-queued` warn once and run as today (no queue) |
| Stale entry | Ignored and removed |
| Config invalid | `yk-ssh` prints the error and exits 2; never guesses |
| No matching key plugged in | Exit before ssh with a clear message; turn released |
| `fido2-token` missing | No AAGUID/PIN tries: offer configured keys in order; no tries line |
| VPN down | `reach` fails fast before the queue; else `ConnectTimeout` bounds the held turn |
| `LocalCommand` not run (auth failed) | ssh exits; the turn dies with the pid |

## Testing

Automated (`make test`), no key: turn order under concurrent registration (many processes),
staleness (dead pid, reused pid, zombie, lock-released pkexec), safe reads (FIFO, symlink, huge
file), implicit polkit turns from a fake `/proc`; config parsing and host matching; `yk-ssh`
decision flow with fake `ssh`, `fido2-token` and sockets (argument and environment it execs
with; release on every exit path; no key read before the turn); askpass modes with a fake shell
IPC; `pkexec-queued` waiting behind an SSH entry; events and notification calls; QML queue-line
and PIN-tries text as pure JS functions. `make gate` clean.

Live, with the user: (1) `yk-ssh` to the old tower with PIN + touch, tries line shown; (2) SSH
live, then `pkexec-queued`: pkexec waits, `Next:` line shows, then goes live after the login;
(3) `pkexec-queued` live, then `yk-ssh`: SSH waits, then proceeds; (4) an `external` host
bypasses everything (and `plain`); (5) route down → fast "route down"; (6) turn timeout notification names the
requester; (7) existing ControlMaster → no queue, no key.

## Rollout

1. Package layout (`src/omarchy_auth_prompts/`), `fido_locks` moved, shims, installed polkit copy
   refreshed; gate green.
2. `turns`, `auth-turn`, `requester`, `events`, `config`, `keys` with tests.
3. `pkexec-queued` joins the turn list.
4. Python askpass and `yk-ssh`; `yk-has-cred` honours the skip flag and stops using
   `fido2-token -L`.
5. Plugin: queue line, PIN tries, replug state; shell restart with no `pkexec` in flight.
6. Live tests 1–7; docs (`machines/omarchy-main.md`, skills, README).

## Open questions

- PIN tries field name in `fido2-token -I` output: confirm on the key itself (a locking read, no
  `pkexec` in flight) before step 4.
- Whether `ssh` reports "PIN blocked until replug" distinguishably to the askpass, or only via its
  exit and stderr; if the latter, `yk-ssh` shows it in a notification instead of the card.
