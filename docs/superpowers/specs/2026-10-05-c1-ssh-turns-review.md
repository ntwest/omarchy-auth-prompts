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
