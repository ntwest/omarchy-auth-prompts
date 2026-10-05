# Red-team review of C1, first draft (2026-10-05)

Three reviews (security; races and SSH behaviour; feasibility and UX) of the first C1 draft
(`2026-10-05-c1-ssh-turns-design.md` at commit `2b475fc`). Checked against OpenSSH portable 10.5
source and man pages, libfido2 1.17 `tools/token.c`, polkit `pkexec.c`, and small flock/proc
experiments. The design was rewritten in response (same file, next commit).

## What changed the design

1. **A wrapper protects only what goes through it.** `yk-ssh` left plain `ssh`, git, scp, sftp,
   rsync and IDEs unqueued (the 2026-10-05 agent `ssh old-tower` incident). A blocking
   `Match exec` in `~/.ssh/config` runs during config parse, before any key use, for every
   ssh-based tool: the gate moves there.
2. **`LocalCommand` as the release hook conflicts with users' configs** (one value per
   connection, first wins; needs `PermitLocalCommand yes`, which could wake a dormant
   `LocalCommand`; shares ssh's stdin/stdout and corrupts `-W`/scp/git streams; `%` tokens expanded
   into `sh -c`). Release instead by watching ssh's `ssh-sk-helper` children.
3. **TOML config duplicated ssh_config.** Host classification belongs to ssh: `Tag` /
   `Match tagged` (OpenSSH has both). Reachability checks were wrong for ProxyCommand/ProxyJump
   hosts and are dropped; VPN and enterprise setups become README guidance.

## Blockers fixed

- `pkexec-queued` entries: "live only while holding `pkexec.lock`" made a waiting entry stale
  (deleted by any reader); and `/proc/locks` records the pid of the `flock(1)` child, not bash
  (experiment: bash 47292, lock owner 47294, unchanged after `exec`). Fix: two-phase liveness
  (`waiting` live by pid; `locked` live while any FLOCK on `pkexec.lock`'s inode exists).

## Majors fixed

- ControlMaster shortcut by socket `connect()` passes a stale or planted socket and races
  `ControlPersist` expiry (`mux.c muxclient` falls back to a direct connection). Fix: ask ssh
  (`ssh -O check`, recursion-safe because the gate exits at once for `-O`).
- Server keyboard-interactive prompts can contain "PIN" (`sshconnect2.c input_userauth_info_req`),
  phishing the PIN in a convincing card. Fix: PIN mode only for ssh's exact local prompt
  `^Enter PIN for (ED25519|ECDSA)-SK key .+: $`; anything else is shown as text marked as from the
  server.
- Classifying hosts from argv misses aliases, case, `-l`, `ssh://`. Fix: no classification of
  our own; every host is gated unless tagged out.
- A turn could be held without limit (slow server, untouched key, failed release). Fix: a
  watchdog with a hard cap that kills that ssh and its `ssh-sk-helper`.
- An orphaned `ssh-sk-helper` (ssh killed mid-touch) keeps the device. Fix: any live
  `ssh-sk-helper` of this user is an implicit turn.
- Ordering helpers by start time against wall-clock `created` mixes clocks (field 22 is boot
  ticks; `btime` conversion ~1 s off) and could put SSH ahead of a later D-Bus helper. Fix: SSH
  waits while any of this user's polkit helpers is live; no cross-clock ordering. Match helpers by
  `cmdline` (`comm` is `polkit-agent-he`) and by user.
- ProxyJump: the inner `ssh -W` inherits environment, not options; an inner gate would wait
  behind its own parent. Fix: a gate whose ssh has an ancestor ssh holding a live turn shares it.
- Package move: the copied `ntw.polkit` plugin cannot import from `src/`; root importing from a
  user-writable repo is an escalation path (matters in C2). Fix: flat modules, symlinked plugins;
  defer `src/` until C2 has a root-owned install.
- `yk-has-cred` is in no repo. Bring it in (with the sysfs device count instead of
  `fido2-token -L`).

## Minors fixed

- `fido2-token -I` prints `pin retries: N` (or `undefined`) and `uv retries: N`, takes the
  libfido2 flock, needs no PIN; it does not expose the power-cycle block, and ssh maps
  `PIN_AUTH_BLOCKED` to a generic error without calling the askpass again. So the replug state is
  inferred (tries dropped by 3+ within one plug-in) and shown as a notification.
- With 2+ keys, a verify-required credential is chosen by touch: the tries line could show the
  wrong key's count. Show it only with exactly one FIDO device.
- The askpass label and root warning must come from the turn entry of its parent ssh, not the
  environment (inherited across ProxyJump).
- Sanitise labels, requester chains and notification text (control characters, markup, 120
  chars); mark entry-derived labels unverified where shown to others.
- The askpass plugin's reply-path regex must follow the FIFO move.
- `.seq` written by temp+rename; recover from corruption with max entry seq + 1; temp files named
  per pid and cleaned when the pid is dead; re-check staleness under the lock; never sleep holding
  it; readers that only display read without the lock.
- `auth-turn` missing → `pkexec-queued` falls back to plain `flock`.
- An always-running watcher is unnecessary: the plugin polls only while a card is open.
- Add an automated test against a throwaway localhost `sshd` with an ordinary key.

## Verified, no change needed

- LocalCommand timing (after auth, before `control_persist_detach`/`fork_postauth`) — moot now.
- `execve` keeps pid and start time; zombies count as dead; tmpfs `rename` is atomic; a dead
  holder releases its `flock`.
- No deadlock in C1: nothing waits for SSH except `pkexec-queued`; both waits are bounded.
- The skip flag (an env var making `yk-has-cred` exit 1) can only reduce the keys offered.

## Process note

One reviewer ran `ssh -V` (prints the version, no connection, no key) despite its read-only rules.

---

# Red-team review of the C1 plan (2026-10-05, plan at `182744f`, spec v2)

Three reviews: code correctness (ran every task's code in a temp copy; 84 tests pass after the
fixes below), spec fidelity and live-machine safety, and real OpenSSH 10.5 behaviour (a throwaway
localhost sshd, ordinary keys, `ssh -F`, `HOME` in a temp dir). The code reviewer's first run of
`test_cli` sent **one real desktop notification** before it stubbed the notifier. Spec v3 answers
the design items; the plan revision answers the rest.

## Design (spec v3)

- **Blocker: the watchdog released the turn mid-PIN.** ssh signs once without a PIN (helper #1),
  asks for the PIN with no helper running, then signs again (helper #2); the 2 s idle rule
  ignored prompts, and the terminal-read pause missed the dialog (askpass wait is
  `anon_pipe_read`; tty host-key question `wait_woken`; running session `poll_schedule_timeout`).
  Fix: an open prompt (an askpass child of ssh, or a terminal read) pauses idle and grace.
- **Blocker: `make test` read the real YubiKey** (`fido2-token -I` through the real gate) and sent
  real notifications; the pkexec shell test wrote the real events log. Fix: test mode.
- Turns could be held forever at an abandoned terminal question (grace paused, no helper):
  absolute cap; kill cap from the first helper.
- The replug notice could never fire (one PIN try per login): compare across turns per plug-in.
- `ssh -O check -l -p host` dropped `-F`/`-o ControlPath`/`-S` and read the default config;
  Task 12's own ControlMaster test failed (2 registrations). Fix: connect to `-G`'s `controlpath`.
- Env variables steered production (runtime/state dirs, timings, log file): honour only in test
  mode.
- Card text not plain text (QML `AutoText`); `clean()` left bidi/zero-width; prompt never
  cleaned.
- ssh re-parses options after the destination (`ssh host -G` printed the config): short-circuit
  must look past it.
- `Match exec` runs under `$SHELL -c`: wrap in `/bin/sh -c`.
- Live tools symlinked into the working tree (Tasks 9–11 would change or break `pkexec-queued`,
  the askpass and the plugin mid-plan): worktree development, a real installer.

## Plan code and execution (plan revision)

- Task 12's log snippet used `seq` before assignment (NameError swallowed by fail-open; test
  `assert 0 == 1`).
- Task 10's test read `args[2]`/`args[4]` instead of `args[1]`/`args[3]`: blocked 120 s.
- Task 3: `@contextmanager … -> Iterator[None]` deprecated under the gate → `Generator[None]`;
  `flock_held` counted waiters → holders only.
- Tasks 7/8: a crash after `register` or a dead watchdog left the entry for the ssh's lifetime →
  remove on exception, `finally` in the watchdog.
- Task 9: any `auth-turn wait` failure became exit 75 → only 75 means timeout; else fall back.
- Task 13 installer: a symlinked `~/.ssh/config` was truncated (reproduced); `--uninstall` failed
  under `set -e` when the Include was the only line; uninstall did not restore the polkit copy or
  the bash `yk-has-cred` (old-tower logins would lose their key). Replaced by `install.py`.
- Task 1's polkit symlink switch: unnecessary in C1, risky (live polkit agent from a tree being
  edited), weak pre-check and restart guard, no rollback. Moved into the installer.
- Task 12: tmp ControlPath too long for a Unix socket; tests saw the real machine's helpers and
  `~/.ssh/config` (no `HOME` override); thin timing margin in the pkexec test.
- Lock taken blocking during ssh's config parse: deadline, fail open.
- Performance: `busy.for_ssh` + `descendants` 27 ms per call on 723 processes; one scan per
  poll, waiters at 250 ms.
- Gate errors: ~35 basedpyright errors from monkeypatch lambdas in tests, `list` iterating a
  `bool`, RUF100/SIM105, PTH111 in `yk_has_cred`, PTH123 in a test, Task 11 count 14 not 15,
  Task 11 edit instructions would delete `replyPath`/`labelStyleOverride`, `events.event`'s
  `wait=` missing from Interfaces, `bin/*` not covered by ruff/basedpyright.
- Task 11 showed a realistic root PIN card on screen without the user: do it with the user,
  labelled TEST.
- Gate catches `Exception` only: catch `KeyboardInterrupt` too (a signal-killed exec makes ssh
  `fatal`).

## Confirmed by measurement

`Match exec` runs once per connection (twice with canonicalisation or `Match final`); the gate's
parent is ssh; ssh waits on it with no timeout; first-pass `%r`/`%p` are not final; `Tag` works
only above the Include, `ssh -P` works; ProxyJump's inner ssh is a direct child and runs its gate
after the outer gate returned; ControlPersist keeps the original pid and start time, with
authentication before the fork; no `ssh-sk-helper` with ordinary keys; `ssh-sk-helper` is started
once per signature (`client_converse`), not for loading key files; for keys in `ssh-agent` the
helper is the agent's child. The Python `yk-has-cred` matches the bash semantics.
