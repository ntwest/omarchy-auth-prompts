# Red-team review of the C2 spec v1 (2026-10-06)

Three reviews of `2026-10-06-c2-key-busy-turns-design.md` v1 (commit `8b4b630`): security/PAM,
races/correctness, feasibility/UX. Checked against linux-pam 1.7.2, polkit 127, Quickshell 0.3.1,
libfido2 1.17, libnotify 0.8.8, Chromium `device/fido/hid`, Mozilla authenticator-rs, the installed
Omarchy shell and the C1 code. Nothing touched a key, PAM, polkit or the desktop. Full reports:
`.superpowers/c2-review/{security,races,feasibility}.md`. v2 of the spec answers every item below.

## Verified sound

- The `pam_exec` exit-code design cannot weaken authentication: only a clean exit 0 gives
  `PAM_SUCCESS`; skipping `pam_u2f` leads at worst to a password prompt.
- Hiding the polkit window does not break the flow; `cookie` is exposed and stable across a wrong
  password; `authenticationRequestStarted` fires once per request.
- Browsers (Chromium family, Firefox) open the key only while a WebAuthn request is pending.
- A same-user attacker forging entries can only stall or downgrade the user's own requests.

## Blockers (fixed in v2)

1. **Hidden card while the key prompts** (security B1, races B2): the waiter and the companion
   decided "ready" separately; every waiter fallback let `pam_u2f` run behind a hidden card. Fix:
   the companion is the only decider and the waiter obeys its state; any PAM message shows the
   card; the companion never hides the card unless the waiter is installed and running.
2. **Deadlock** (races B1, feasibility F2): an ssh arriving between a `pkexec-queued` turn and the
   polkit entry, or a D-Bus flow behind a pkexec entry, waited in a cycle until the 60 s limit.
   Fix: a linked polkit entry takes its link's place; polkit never waits for pkexec entries; pkexec
   never starts while a polkit entry lives; one shared ready function.
3. **Cancel race** (races B3, security M2, feasibility F3): the entry was removed before the waiter
   saw `cancelled`, so `pam_u2f` ran for a dead request. Fix: tombstones until the helpers die.

## Majors (fixed in v2)

- Helper matching: by unit instance name (agent pid, uid, connection counter), not by "as they
  appear"; orphans and the newest-helper rule.
- Root and user see different openers: one decider plus a bounded root-side safety check.
- Exit-0 polarity trap with reused `fido-wait-free` code: exit 0 from one guarded line only.
- Notifications have no buttons and expire: critical urgency, click to cancel, dismiss by token.
- Quickshell's overlap bug becomes likelier: the local queue patch is a prerequisite.
- Polite libfido2 waiters look like lock-free openers: classified as `waiting`, never cancel.
- Mid-request cancel after the key is no longer used, and self-cancel by our own `fido2-token`
  reads: narrowed to "while our request uses the key"; ownership by process tree.
- A card appearing after a silent wait grabs typing: input guard.
- Wrong-PIN check collided with the next turn: moved inside the turn, plug identity compared.
- Limits undefined (total vs external time) and waiter backstop drift: total time, deadline in the
  entry.
- v1/v2 coexistence with a running C1: ssh/pkexec stay v1; polkit is v2; install waits for C1.
- C1's polkit-helper fallback was a hole or a deadlock: per-helper rule.

## Minors (folded into v2)

SIGALRM default action; `quiet_log`; uid from the waiter's cgroup, not `PAM_USER`; dirfd-relative
reads with caps; cancel the flow before writing `cancelled`; refuse setuid-helper machines; the
PAM-file adjacency check and line-removal uninstall; cookie on stdin, not argv; other-uid helpers
never cancel; companion SIGTERM, startup pruning and flows already active at load; D-Bus client
cancels; lock-screen check while waiting; `pkexec-queued` terminal line; inotify scan triggers;
notification wording; place in line wording; connect pauses the watchdog grace; truncated comms.

## Still to measure

Conditional WebAuthn (passkey autofill) holding the key; other openers in daily use; helper
start-to-claim time under load.
