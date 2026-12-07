---
kind: plan
status: partial
owner: ntw
created: 2026-09-16
last_verified: 2026-12-05
---

# Security: requests at a locked screen, and requests from SSH

Status: **finding confirmed and mitigated in the dialog** (2026-09-16); upstream proposal and
Omarchy report drafted for email to <security@omarchy.org>, **not sent**; remote-session PAM plan **not built**.

## Finding: a touch at the lock screen approves a hidden request

Setup: Omarchy 4.0.4, Omarchy's built-in FIDO2 setup (`auth sufficient pam_u2f.so cue` in
`/etc/pam.d/polkit-1`), Quickshell 0.3.1 polkit agent.

Quickshell starts a PAM session as soon as a polkit request arrives
(`src/services/polkit/flow.cpp`, `AuthFlow::setupSession`), whether or not the session is locked.
The dialog itself is hidden behind the lock screen, but pam_u2f is already waiting on the security
key, which blinks. A touch approves the request without anyone seeing what it is.

Evidence (stock `omarchy.polkit` dialog, Omarchy 4.0.4, 2026-09-16):

| Test | What happened |
| --- | --- |
| stockT8b | screen locked at 21:24:03.28; request (`pkexec /usr/bin/true stockT8b`) at 05.25; the blinking key was touched at the lock screen; pkexec exit 0; journal `Executing command [USER=root] … [COMMAND=/usr/bin/true stockT8b]` at 06.63; unlocked at 12.96, 6.3 s later |

### Threat model and severity

**Assessed 2026-09-16: low risk, but a real privilege escalation.** It needs code already running
as the user, plus a touch nobody examines. Accidental or habitual touches are common, especially on
laptops.

What the attack needs:

- **A pending request.** Anything running as the user can create one after the screen locks, and
  wait: a script, an update helper, a malicious package, a compromised app, or a login as the user
  over SSH (see [Requests from an SSH session](#requests-from-an-ssh-session)).
- **One touch on the blinking key**, from anyone. Nothing on screen shows the command, so whoever
  touches it doesn't know what they approved.

Scenarios, from most to least likely:

1. **The user's own touch.** The user comes back to a locked machine, sees the key blinking and
   touches it out of habit. People are trained to touch a blinking key.
2. **An accidental touch, especially on a laptop.** A key that stays plugged in is easy to brush:
   a 5C Nano sits flush in a laptop's port, and its touch surface is its exposed end. Picking up the
   laptop, closing the lid or resting a hand beside the port is enough. Any registered key plugged
   in counts.
3. **A bystander**, such as a coworker or cleaner, touching a blinking key at an unattended locked
   machine.
4. **A physical intruder alone.** Without code already running as the user, there's no pending
   request to approve. An intruder who also has a shell as the user already has easier options.
   This is the least likely scenario.

Why the severity is low:

- Nothing reaches the machine from outside on its own; the attacker needs user-level code
  execution first.
- Code running as the user can already fake a password prompt or wait for the user to run `sudo`.
  Linux desktops largely treat same-user compromise as game over, and Omarchy's policy counts only
  gains of access or permissions ("gain access, permissions or control they didn't already have").

Why it's still worth reporting:

- The victim does almost nothing: no password, no fake prompt to fall for, just a touch.
- The lock screen hides the one thing that would give it away, the command.
- It turns user-level malware into root.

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

### Where and how

Researched 2026-09-16. **Nothing has been sent.**

- **Channel: email <security@omarchy.org>**, with the subject "Security report". It is the only
  channel in Omarchy's policy, <https://omarchy.org/security/>. The same text is in the repo at
  <https://github.com/omacom/omarchy/security/policy> (`.github/SECURITY.md`, added in PR #9226 on
  2026-08-30). <https://omarchy.org/.well-known/security.txt> names the same address.
- The repository is now `omacom/omarchy`; `basecamp/omarchy` redirects there.
- **Fallback:** GitHub private vulnerability reporting is turned on,
  <https://github.com/omacom/omarchy/security/advisories/new>. The policy doesn't mention it, so
  use it only if the email gets no answer.
- **Not these:** a public issue, Discord or social media before a fix ships. 37signals' HackerOne
  program covers Basecamp and HEY, not Omarchy.
- **What the policy asks for:**
  - the affected component and Omarchy version
  - what an attacker can do before and after exploiting it
  - steps to reproduce, with any proof of concept
  - preferred contact details
- **What counts:** a bug that lets an untrusted or lower-privileged party gain access, permissions
  or control they didn't already have. Anything less is handled as an improvement.
- **Conduct:** test only your own systems, go no further than a demonstration needs, and allow
  reasonable time for a fix before publishing.
- **Credit:** confirmed reporters are listed at <https://omarchy.org/security/credits/>, linked to
  an X profile. No response time is promised.

### Before sending

- [x] Reproduce on the **stock** `omarchy.polkit` dialog. Done 2026-09-16 21:24 with
      `polkit-dialog/live-test/stock-lock-test.sh`: the root command ran 6.3 s before the unlock
      (`stockT8b` in the evidence table).
- [ ] Confirm the versions at the time of sending: `pacman -Q omarchy quickshell pam-u2f`.
- [ ] Decide the contact address and whether to give an X handle for the credits page.
- [ ] Decide whether to offer the dialog patch; an export against 4.0.4 is still to be made.
- [ ] Leave the SSH case out until it has been tested over a real SSH login (see below).

### Email draft

> **To:** <security@omarchy.org>
> **Subject:** Security report: a key or fingerprint touch at the lock screen approves a hidden polkit request
>
> **Affected component and version**
> The polkit authentication agent, where Quickshell's polkit service drives the `omarchy.polkit`
> dialog, combined with Omarchy's Setup > Security > Fido2. Tested on Omarchy 4.0.4, Quickshell
> 0.3.1, pam-u2f 1.4.0, Arch Linux. Setup > Security > Fingerprint should be affected in the same
> way (`pam_fprintd` also waits for input), but I have no fingerprint reader to test it.
>
> **What happens**
> Quickshell starts the PAM conversation as soon as a polkit request arrives
> (`AuthFlow::setupSession` in `src/services/polkit/flow.cpp`), even while the session is locked.
> Omarchy's FIDO2 setup puts `auth sufficient pam_u2f.so cue` first in `/etc/pam.d/polkit-1`, so
> pam_u2f starts waiting for a touch at once and the key blinks. The dialog is hidden behind the
> lock screen, but a touch on the key completes authentication. The command runs as root before
> anyone unlocks the session, and the request is never shown.
>
> **Before and after**
>
> - Before: a program running as the user can't run commands as root unless the user approves a
>   dialog that shows the command.
> - After: a program running as the user (malware, a malicious package, or a login as the user)
>   can issue `pkexec` after the screen locks and wait. Any touch on a plugged-in key then runs
>   its command as root, with nothing shown:
>   - the user's own habitual touch on a blinking key when they come back to the machine
>   - an accidental touch, which is common on laptops, where a key like the YubiKey 5C Nano
>     stays plugged in and is easy to brush
>   - a bystander at the locked machine
>
> **Severity (our assessment):** low. It needs code already running as the user, which could also
> try to phish the password. But it escalates that to root without a password or a visible prompt,
> and the lock screen hides the command.
>
> **Steps to reproduce**
>
> 1. Run Setup > Security > Fido2 and register a key.
> 2. In a terminal in the session, run `sleep 5; pkexec /usr/bin/true lock-test`.
> 3. Within those 5 seconds, lock the screen with `omarchy system lock`.
> 4. Once the key blinks, touch it at the lock screen, without unlocking.
> 5. Unlock, then run `journalctl -b | grep 'lock-test'`. The line
>    `Executing command [USER=root] ... [COMMAND=/usr/bin/true lock-test]` is timestamped before the unlock.
>
> Our run on the stock `omarchy.polkit` dialog (2026-09-16):
>
> - Screen locked at 21:24:03.28, and the request arrived at 21:24:05.25.
> - The key was touched at the lock screen; pkexec exited 0.
> - The journal shows the root command at 21:24:06.63; the session was unlocked at 21:24:12.96,
>   6.3 s later.
>
> **Suggested fix**
> Don't start PAM for a polkit request while the session is locked (`ext-session-lock-v1`, which
> Quickshell already implements as `WlSessionLock`). Queue the request until unlock, with a
> timeout, or let the agent hold new sessions. As an interim measure in the dialog, we check the
> lock state when a request opens and every 500 ms while it's open, cancel it if locked, and
> notify the user after unlock.
>
> - Tested: the command doesn't run.
> - Remaining gap: polkit's helper has already started pam_u2f, so the key still blinks and a touch
>   does nothing. We can share the patch.
> - Password-only setups aren't affected, because nobody can type into a hidden dialog.
>
> **Contact**
> [email address] · credit as [name / X handle, or none]

## Requests from an SSH session

**The desktop dialog is not involved.** An SSH login is its own logind session (`Remote=yes`); the
dialog's agent is registered for the graphical session only, and `man pkexec`: "If no authentication
agent is available, then pkexec will register its own textual authentication agent." So `pkexec`
over SSH prompts in the terminal and the lock-screen mitigation does not affect it. (From the
documentation; not yet run over a real SSH login.)

**Requests routed to the desktop from an SSH login (inferred 2026-09-16, not tested over SSH).**
A login over SSH doesn't need the text prompt. It can send a request to the desktop's agent
instead, where the lock-screen finding applies:

- polkit sends a request to the agent of the requesting process's session. Processes outside any
  login session go to the user's graphical session.
- Evidence: on 2026-09-16 the tests' `pkexec` ran from a shell in
  `app-Hyprland-xdg-terminal-exec-….scope` under `user@1000.service`, not in the graphical session's
  `session-2.scope`, and stockT8b still reached the desktop dialog. logind reports the graphical
  session as the user's display session.
- A login as the user over SSH can start a process in the same place, for example
  `systemd-run --user pkexec …`, or through Hyprland's command socket with `hyprctl dispatch exec …`.
  The request then waits behind the lock screen for a touch (scenarios in
  [Threat model and severity](#threat-model-and-severity)).
- It can't register an agent of its own for the graphical session, since polkit accepts only a
  registration from inside that session, and it doesn't need one.
- Test plan, not built: over SSH from another machine, run
  `systemd-run --user pkexec /usr/bin/true sshT8b` while the target's screen is locked, on the stock
  dialog, then touch the key plugged into the target. Script it in one run like `stock-lock-test.sh`.

**pam_u2f also uses the keys plugged into the machine.** `/etc/pam.d/sudo` and `polkit-1` run
pam_u2f for every request, and pam_u2f only sees local USB devices. Over SSH that means:

- `sudo` or `pkexec` waits for the machine's keys, up to ~29 s per registered key plugged in (about 58
  s with both), before the password prompt appears in the terminal;
- anyone at the machine can approve the remote command by touching the blinking key, locked screen or
  not. Same class as the lock-screen finding; pam-u2f issue
  [#384](https://github.com/Yubico/pam-u2f/issues/384).

SSH login itself is unaffected: `/etc/pam.d/sshd` includes `system-remote-login` without pam_u2f,
and an SSH login needs its own credentials.

**Plan (not built):** skip pam_u2f when the request comes from a remote session. In #384,
`pam_succeed_if rhost` works for the SSH login but not for `sudo` inside an SSH session (rhost is
not passed on). Instead, before the pam_u2f line in `sudo` and `polkit-1`:

    auth [success=1 default=ignore] pam_exec.so quiet /usr/local/lib/pam-remote-session

where the script exits 0 when the calling process's logind session has `Remote=yes`. Open
questions: how the script finds the caller's session under `sudo` (PAM_TTY, the parent process) and
under polkit's helper (the subject process); control values checked against `pam.conf(5)`. Test
from the laptop over SSH, with a root shell kept open and the PAM files copied aside.

**Alternatives to skipping the key:** `plans/remote-ssh-auth.md` (retired 2026-11-14; in Git at `ce94c33`) compares using the
laptop's key (pam_u2f `manual` mode, or agent forwarding with pam_rssh), TOTP with touch, and
rejected options, with a recommended order and five open questions. On hold since 2026-09-16.
