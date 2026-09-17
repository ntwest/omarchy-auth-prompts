# Security: requests at a locked screen, and requests from SSH

Status: **finding confirmed and mitigated in the dialog** (2026-09-16); upstream proposal and
Omarchy report drafted, **not sent**; remote-session PAM plan **not built**.

## Finding: a touch at the lock screen approves a hidden request

Setup: Omarchy 4.0.4, Omarchy's built-in FIDO2 setup (`auth sufficient pam_u2f.so cue` in
`/etc/pam.d/polkit-1`), Quickshell 0.3.1 polkit agent.

Quickshell starts a PAM session as soon as a polkit request arrives
(`src/services/polkit/flow.cpp`, `AuthFlow::setupSession`), whether or not the session is locked.
The dialog itself is hidden behind the lock screen, but pam_u2f is already waiting on the security
key, which blinks. A touch approves the request without anyone seeing what it is.

Evidence (live test, tower):

| Test | What happened |
|---|---|
| T8 | screen locked at 19:56:29.5; request at 32.56; pam_u2f reached the key at 32.96, still locked |
| T8b | screen locked at 19:58:13.0; request at 16.09; key waiting at 16.60; the user touched the blinking key at the lock screen; journal: `Executing command [USER=root] … [COMMAND=/usr/bin/true T8b]` at 18.53; unlocked at 26.05, 7.5 s later |

Who can exploit it: someone at the locked machine, but only while a request is pending. Anything
running as the user can create one (a script, an update helper, malware waiting for the screen to
lock), and the person touching the key never sees the command.

Also affected, not tested here (no reader on the tower): the stock Omarchy dialog (the flow starts
in Quickshell, not in the dialog code), and fingerprint readers, since pam_fprintd waits the same
way and a finger on the reader of a locked laptop would approve a pending request.

## 1. Mitigation in the dialog (built)

`PolkitAgent.qml` checks the lock state (`omarchy-hyprland-session-locked`, ~11 ms) when a dialog
opens and every 500 ms while it is open. When the session is locked it cancels the request. After
unlock it sends "Privileged request blocked: Blocked while the screen was locked: Authorize running
'…'. Run it again if it was yours.", which stays; and, if the cancelled request is still waiting on
a key at that moment, the separate "Security key still waiting" notice, which is dismissed once the
key is released (a press or its timeout; T8f). An unknown lock state lets the request through and
logs a warning.

T8c (2026-09-16): request at 20:09:19.061 while locked, cancelled 23 ms after the dialog began,
pkexec exited 126 ("Request dismissed"), the command did not run. polkit's helper had already
started pam_u2f, so the key still blinked; the user's touch at the lock screen was refused ("No
session for cookie"). Notification sent after unlock at 20:09:26.

Remaining gap: the orphaned wait still makes the key blink at the lock screen, inviting a touch that
now does nothing. Only a cancel from inside the helper stops that (see [pam-u2f.md](pam-u2f.md),
proposal 2). Trade-off: a legitimate request made while the user is away fails and must be run
again.

## 2. Upstream proposal for Quickshell (not sent)

Quickshell's polkit agent should not start a PAM session while the Wayland session is locked. Shape:
when a request arrives, or a session is due to restart after a failure, and the session lock is
active (`ext-session-lock-v1`, which Quickshell already implements as `WlSessionLock`), queue the
request and start PAM on unlock; or expose the choice to the agent (for example a property on
`PolkitAgent` to hold new sessions, plus a way to start a queued flow). Either removes the need for
dialog-side polling, and covers fingerprint readers too.

Points to raise: fingerprint and security key are the affected methods; password prompts are safe
because nobody can type into a hidden dialog; a queued request may need a timeout so callers do not
wait forever.

## 3. Report to Omarchy (draft, not sent; the user decides)

Send privately first: GitHub's "Report a vulnerability" form on the Omarchy repository (security
advisory), not a public issue.

> **Title:** Security key or fingerprint touch at the lock screen approves a hidden polkit request
>
> **Affected:** Omarchy 4.0.4 with Setup > Security > Fido2 (and, by the same mechanism, Setup >
> Security > Fingerprint), stock `omarchy.polkit` dialog on Quickshell 0.3.1.
>
> **Summary:** Quickshell's polkit agent starts PAM as soon as a request arrives, even while the
> session is locked. With `pam_u2f` (or `pam_fprintd`) in `/etc/pam.d/polkit-1`, the authenticator
> waits for a touch behind the lock screen. Touching the blinking key approves the request, and the
> command runs as root before the user unlocks and without the request ever being shown.
>
> **Reproduce:** set up FIDO2 through Omarchy; run `omarchy system lock`; from a process in the
> session run `sleep 3; pkexec /usr/bin/true`; at the lock screen touch the blinking key; unlock.
> The journal shows `Executing command [USER=root] … /usr/bin/true` from before the unlock.
>
> **Impact:** anyone with physical access to a locked machine can approve a pending privileged
> request they cannot see; any program running as the user can create such a request and wait.
>
> **Suggested fixes:** hold polkit requests while the session is locked (Quickshell or the dialog);
> interim: cancel requests while locked and notify after unlock (tested patch available).

## Requests from an SSH session

**The desktop dialog is not involved.** An SSH login is its own logind session (`Remote=yes`); the
dialog's agent is registered for the graphical session only, and `man pkexec`: "If no authentication
agent is available, then pkexec will register its own textual authentication agent." So `pkexec`
over SSH prompts in the terminal and the lock-screen mitigation does not affect it. (From the
documentation; not yet run over a real SSH login.)

**But pam_u2f still uses the keys plugged into the tower.** `/etc/pam.d/sudo` and `polkit-1` run
pam_u2f for every request, and pam_u2f only sees local USB devices. Over SSH that means:

- `sudo` or `pkexec` waits for the tower's keys, up to ~29 s per registered key plugged in (about 58
  s with both), before the password prompt appears in the terminal;
- anyone at the tower can approve the remote command by touching the blinking key, locked screen or
  not. Same class as the lock-screen finding; pam-u2f issue
  [#384](https://github.com/Yubico/pam-u2f/issues/384).

SSH login itself is unaffected: `/etc/pam.d/sshd` includes `system-remote-login` without pam_u2f,
and the tower accepts only security-key SSH keys.

**Plan (not built):** skip pam_u2f when the request comes from a remote session. In #384,
`pam_succeed_if rhost` works for the SSH login but not for `sudo` inside an SSH session (rhost is
not passed on). Instead, before the pam_u2f line in `sudo` and `polkit-1`:

    auth [success=1 default=ignore] pam_exec.so quiet /usr/local/lib/pam-remote-session

where the script exits 0 when the calling process's logind session has `Remote=yes`. Open
questions: how the script finds the caller's session under `sudo` (PAM_TTY, the parent process) and
under polkit's helper (the subject process); control values checked against `pam.conf(5)`. Test
from the laptop over SSH, with a root shell kept open and the PAM files copied aside.
