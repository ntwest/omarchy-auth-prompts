# Review of the auth prompt queue spec (2026-10-05)

Three adversarial reviews (security/PAM, races/correctness, QML feasibility/tooling) of
[`2026-10-05-auth-prompt-queue-design.md`](2026-10-05-auth-prompt-queue-design.md). Their
findings **supersede that spec**; project C gets a new one built on this list. Verified against
the unit files, man pages and upstream source (Quickshell v0.3.1, OpenSSH portable, linux-pam,
polkit) unless marked inferred.

## Decision taken from the review

The work splits into three projects, in order: **A** `pkexec-queued` wrapper plus a handoff for a
separate agent to patch Quickshell locally (nothing sent upstream); **B** repo groundwork (uv,
Makefile, strict gate); **C** the SSH/polkit queue, re-specified.

## Blockers

1. **Quickshell does not serialise polkit requests (verified, `agentimpl.cpp`).**
   `activateAuthenticationRequest` pops the request, so the queue is empty while a flow is live;
   the next `initiateAuthentication` sees `size() == 1` and activates at once, replacing
   `bActiveFlow`. The first flow's PAM keeps running unseen, and when it completes,
   `finishAuthenticationRequest` deletes the *second* flow while its request is pending: that
   `pkexec` hangs (polkitd's call has no timeout). This is the user's "lost request" and fits the
   2026-10-03 `the cancelled request was not found in the queue` warning. The earlier claim in this
   repo that Quickshell queues requests was wrong (taken from a summarised fetch, not the source).
2. **The PAM waiter cannot write `/run/user`.** `polkit-agent-helper@.service`:
   `ProtectSystem=strict`, and the pam-u2f drop-in `ProtectHome=read-only`, which covers
   `/run/user` too (`systemd.exec(5)`). Also `UMask=0077`. Direction for C: the waiter only reads.
3. **Hiding the dialog from user-writable state lets a request be approved unseen.** A forged,
   permanently "live" SSH entry keeps the dialog hidden after the 60 s fail-open while `pam_u2f`
   waits for a touch. Visibility must follow PAM conversation state (any PAM message shows the
   dialog), with a hard cap on the hidden state.
4. **ssh opens the key before asking for the PIN** (`sshconnect2.c identity_sign`,
   `sk-usbhid.c sk_sign` → `sk_probe`). Order: touch notice, open, PIN askpass, touch notice, open.
   The askpass cannot gate device access; only `yk-ssh` can, before ssh starts. ssh does not retry
   a wrong PIN.
5. **`yk-ssh` runs `ssh -G`, whose `Match exec` runs `yk-has-cred` (`fido2-token -I`) before any
   wait.**
6. **The 60 s override cannot stop ssh**: `ssh-sk-helper` stays in `fido_dev_get_assert`. On
   override the SSH side must kill ssh and `ssh-sk-helper`, and the waiter still waits for a free
   key.
7. **Turn order race**: timestamp taken before the entry is visible; wall clock. Needs an `flock`
   around sequence assignment and turn checks, and a counter.

## Majors

- Lock-screen cancel is gated on `dialogVisible` (`PolkitAgent.qml` ~63, 293, 388): a hidden
  request would never be lock-checked. Separate visibility from the lock check.
- An interactive or ControlMaster ssh holds the turn for the session. Release after
  authentication with `-o PermitLocalCommand=yes -o LocalCommand=…` (runs before
  `fork_postauth`); skip the queue when a live control socket serves the connection.
- A cancelled polkit request's helper keeps running in `pam_exec` (socket mode: no SIGTERM), so its
  turn stays live and `pam_u2f` later opens the key for a dead request. Needs a cancel mark the
  waiter reads, and `[system_err=die default=ignore]`-style handling.
- A wrong password restarts the PAM session (`AuthFlow::completed(false)` → `setupSession`): a new
  helper and waiter. Key the polkit turn to the flow, not the helper pid.
- An orphaned helper (~30 s after cancel) looks like a live first polkit entry.
- No source for the polkit action text on the SSH card: the dialog must publish it.
- "Who asked" must be captured at flow start (after a lock cancel `pkexec` is gone); matching the
  message to `pkexec` argv is lossy (resolved path, unquoted, truncated, options first).
- QML cannot watch directories; one long-running `/usr/bin/python3 -I` watcher emitting JSON lines.
  Use absolute interpreter paths (mise shims add ~15 ms). Notifications via
  `omarchy-notification-send` with `Quickshell.execDetached`.
- Both overlay windows can coexist for `closeTimer`'s 300 ms; hide the window as soon as `closing`.

## Minors

- `pam_exec`: no own timeout; keep `quiet` (else signal text reaches the dialog); keep SIGALRM's
  default action; child's parent is the helper; `PAM_USER` may not be the desktop user.
- Planted FIFO or huge file in the turn dir can stall a reader: `O_NONBLOCK`, `fstat` regular,
  cap reads.
- Liveness: `/proc/<pid>/stat` start time is field 22, parse after the last `)`; treat zombies as
  dead; never `kill(pid, 0)` (EPERM on root helpers).
- Host-key questions reach the askpass as text prompts.
- Forged events: cap, sanitise, mark unverified.
- `install.py`: replace an existing `fido-wait-free` line; match live `auth` lines only; temp file +
  `fsync` + `rename`; `#!/usr/bin/python3 -I`, explicit `sys.path`, `compileall` at install
  (`__pycache__` cannot be written under `ProtectSystem=strict`).
- Tooling: existing Python has 59 ruff and 307 strict basedpyright findings (mostly missing
  annotations). Type `fido_locks` and `security-key-status`; retire `fido-wait-free`; keep
  `research/`, `live-test/`, `fido-contention-watch` out of the gate.
- `ntw.polkit` is a copied plugin whose `security-key-status.py` imports its sibling
  `fido_locks.py`; symlinking the plugin works (`PluginRegistry.entryPointUrl` checks a string
  prefix).

## Added requirements for C (from the user, after the review)

- **PIN retries on the SSH card and in SSH notifications.** `yk-ssh` captures the key's remaining
  PIN tries from the `fido2-token -I` read that `yk-has-cred` already does (no PIN, no touch), only
  inside SSH's turn, and passes it to the askpass: "8 PIN tries left", a warning at 3 or fewer.
  Verify the `-I` field name on the key itself before relying on it.
- **`yk-has-cred` lists devices with `fido2-token -L`, a lockless open** (the risky kind, per
  `skills/security-keys`). Replace it with the sysfs scan `security-key-status.py --count` uses.
- **No unchecked `ssh old-tower` from agents.** On 2026-10-05 an agent's `ssh old-tower` after the
  8 h ControlMaster expired started a fresh security-key login with no askpass (empty PIN, failed).
  Agents check `ssh -O check old-tower` first and use `yk-ssh` for a new login.

### PIN tries line (agreed 2026-10-05 from a rendered preview)

Both dialogs, whenever a security-key PIN is asked for (SSH always for verify-required keys; polkit
only if `pam_u2f` gets `pinverification=1`). One line under the PIN field, sized to fit the card
without eliding:

| Remaining tries | Text | Style |
|---|---|---|
| 4 or more | `8 PIN tries left` | foreground, 0.66 opacity |
| 2–3 | `Only 3 PIN tries left` | `Color.polkit.textError` |
| 1 | `Last try: wrong PIN erases key's logins` (shorten to fit if needed) | error colour, bold |
| key reports `PIN_AUTH_BLOCKED` (3 wrong in a row) | `Unplug and replug the key, then try again` | error colour |

Facts behind it: 3 consecutive wrong PINs block further attempts until the key is power-cycled
(CTAP2 `PIN_AUTH_BLOCKED`, nothing lost); the total of 8 only resets on a correct PIN, and at 0 the
PIN is blocked (`PIN_BLOCKED`) until a FIDO reset, which erases resident credentials (the SSH
keys) and passkeys. Open for C: where the polkit side reads the count (`pam_u2f` does not report
it) without colliding with `pam_u2f`'s own device access; SSH reads it in `yk-ssh`'s existing
`fido2-token -I` check, inside its turn.
