# Screen and boot unlock with USB, either YubiKey, or password Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. This document authorizes planning only; implementation and rollout need a later owner request.

## 25 November 2026 review: planning only

This file authorizes planning only. It does not authorize enrollment, initramfs changes, installation, or a reboot.

The file is the 25 October 2026 draft, placed on master as a draft.

"What works today" is the 25 October record.

The 25 November review left that section as written.

Both laptops had rebooted on their USB keyfiles.

Main's USB key was enrolled.

The rebuilt boot image had passed the checks named in that section.

Main had not been reboot-tested.

The repository had no `boot/` code.

The UUID table in that section is also the 25 October record.

The 25 November review did not check those UUIDs again.

The proposal names two keys: the YubiKey 5 NFC, serial REDACTED-NFC-A, and the YubiKey 5C Nano, serial REDACTED-NANO-C.

The 14 November enrollment record (moved to private `machine-configuration-omarchy-main`, `yubikey/2026-11-14-yubikey-0408-enrollment.md`) names a third key, the YubiKey 5 Nano, with connector name USB-A.

This proposal's key list leaves that key out.

Super+K and Super+P are unapproved.

The proposal binds Super+K to the security key and Super+P to the password.

Super stays unbound.

New tools use arrow keys to move and Ctrl to act.

One owner question stays open.

For the middle policy, PIN once per boot, the draft proposes that a successful disk PIN satisfies that boot's first screen-key PIN requirement.

The screen unlock stays a separate action.

After a USB or passphrase boot, the first screen-key unlock still requires PIN plus touch.

The owner has not confirmed that proposal.

Tasks 1 through 5 stay planning tasks.

Ordinary SSH approval still comes before this track opens.

This copy leaves the lock-screen request, the 9 October boot-unlock design, and the 10 October boot-unlock plan unchanged.

**Goal:** Give the main tower and both laptops a clear password-or-YubiKey screen unlock, and USB-first disk unlock with either enrolled YubiKey as the next option.

**Architecture:** Keep the existing Wayland session lock and add a separate security-key authentication flow. Extend the existing M4 boot coordinator design with a USB-first stage. Screen authentication and disk authentication share wording and policy concepts, but use separate credentials and runtimes.

**Tech Stack:** Quickshell/QML, PAM/pam_u2f, Python auth-turn tooling, Rust/libfido2/libcryptsetup for the proposed M4 boot components, Plymouth, mkinitcpio and Limine.

**Spec:** [M4 design](../specs/2026-10-09-m4-boot-unlock-design.md), [M4 build plan](2026-10-10-m4-boot-unlock.md), [screen-lock request](../../plans/lock-screen.md), and the proposed scope and UX below. USB precedence and a local-first rollout must be reconciled with the older M4 documents before implementation.

## Agent Index

- **Kind:** plan
- **Status:** draft
- **Read when:** planning password/YubiKey screen unlock or USB/YubiKey disk unlock on the tower and laptops.
- **Search terms:** screen lock, USB keyfile, FIDO2, either YubiKey, M4, Plymouth, password fallback.
- **Last verified:** 2026-10-25
- **Verification scope:** Repository source, installed screen lock, laptop USB reboot tests, and tower USB enrollment and boot-image checks. The tower has not been reboot-tested.

## Global Constraints

- Planning does not enroll YubiKeys, migrate initramfs, enable updates, or reboot machines.
- Keep existing disk passphrase and USB slots. Never use `--wipe-slot=fido2` or remove a password slot.
- Screen password authentication remains independent of key availability, key-attempt failures and the auth-turn queue.
- Hold the compositor lock through failures, method switches, shell recovery and cancelled key attempts.
- Hardware calls have one owner. No libfido2 probes overlap PAM, polkit, SSH, or another key operation. Presence indicators use sysfs.
- Preserve polkit, SSH, fingerprint, startup-lock, hibernation and Limine snapshot behavior.
- Runtime Python remains `/usr/bin/python3` with the standard library. Boot code follows the M4 Rust design and cannot depend on the desktop shell or Python.
- Auth-tooling installation uses the release installer. Leave `sudo` unchanged as a recovery path.

## What works today

Both laptops rebooted using their new USB keyfiles on 2026-10-25. Each has its original root passphrase slot and one USB slot, with no FIDO2 token enrolled. USB update approval also passes, but their nightly update timers are not installed.

All three desktops now run the basement's `lock-at-login` helper. Both laptop live lock tests passed.

Main's Hyprland configuration reloaded successfully. Its USB key has now been enrolled and tested against root LUKS. The rebuilt boot image passed command-line, hardware-support and no-plaintext-key checks. Its update approval still passes. Main has not yet been reboot-tested with that image.

The installed lock service has separate password and fingerprint `PamContext` flows. Its password service is `omarchy-lock-password`.

The auth repo has no `boot/` implementation, including in the registered M4 worktree inspected on this date. The older M4 documents are designs and tasks, not evidence of an installed service.

The intended YubiKeys are the existing 5 NFC, serial `REDACTED-NFC-A`, and 5C Nano, serial `REDACTED-NANO-C`.

Their SSH, polkit and unattended-update registrations do not enroll them for screen or disk unlock.

| Machine | USB filesystem UUID | Root LUKS UUID |
| --- | --- | --- |
| `omarchy-main` | `369f6125-9093-4b2d-a4b6-e48d3aa6068c` | `32d7fa2e-8cf0-4cfa-a100-a9767ef43603` |
| `omarchy-legion-laptop` | `37c66e69-9afe-484c-af62-35f87435a77f` | `cd4e6d66-1e53-4122-9bd0-2012d5fd8532` |
| `omarchy-asus-l203m` | `77e2f409-df6a-491a-b210-f662733c7b32` | `f71f0c0a-f9b9-4191-912d-f20fbe30cee9` |

## Recommended UX and alternatives

Give the screen lock explicit **Password** and **Security key** choices, with a configurable default. Use **Security key first** as the usual default; support **Password first** without changing credentials or PIN policy. On a new lock, select the configured default and show its controls with visible keyboard focus. On display wake, preserve any deliberate method selection and in-progress password input. When Security key is selected, automatically arm one bounded attempt once the lock is visible, the display is awake, and it owns its hardware turn. If policy requires PIN, show that field first and wait for submission before arming touch. An explicit key touch is still required; insertion alone never unlocks the desktop.

Support `Super+K` for Security key and `Super+P` for Password from every authentication state. Switching to Password cancels the key attempt and focuses the password field immediately; worker cleanup cannot delay password entry. Switching back clears the password field and selects the key controls. Start a fresh key attempt only after the previous worker has released the hardware; show **Finishing previous attempt** while waiting. Key insertion never replaces a partly typed password. Verify these Super combinations reach the locked surface rather than triggering compositor actions; Tab and Enter remain available.

`Tab` and `Shift+Tab` move through the method selector and its active controls. Left and right arrows change methods only while the selector has focus, so password cursor movement remains normal. `Enter` activates a focused method or submits its active form. `Escape` cancels the active attempt and returns focus to the method selector without unlocking. It suppresses automatic key arming, including on display wake, until explicit key selection or a new lock lifecycle. Show shortcut hints and a visible selected-method indicator. Ordinary `p` and `k` characters remain text input.

The touch worker must own a cancellable FIDO request. On password selection, Escape, display blanking, suspend, unlock, or loss of the lock surface, signal that worker to cancel its own request, close the device and then release its auth turn. Cancelling only the UI or its PAM context is insufficient evidence of hardware release. An active touch wait occupies the key; prompt cancellation makes it available to the next owner.

Use the request owner's libfido2 cancellation and timeout controls, with an interruptible wait and a bounded cleanup deadline. A separate process opening the key on another channel cannot cancel the original request. Do not use process termination alone as the normal cleanup path.

If cancellation stalls past the cleanup deadline, terminate and reap the worker group, retain the hardware exclusion, and show **Replug the security key** while password authentication remains usable. Release that exclusion only after the old worker and handles are gone and sysfs reports removal of the affected device followed by a new plug instance. Do not start overlapping key operations or periodic hardware probes to force progress.

Measure a target of at most one second from a cancellation event to a fresh authorized key operation starting on a responsive key. This is an attended acceptance target for both YubiKeys, not a measured result or a promise about failed hardware. Test the next real operation as well as worker exit and software-lock release.

Re-arm automatically on the next lock appearance or display wake, respecting the current method, PIN policy and Escape suppression. After failure or timeout while the display stays awake, require an explicit retry rather than looping assertions.

Reuse the auth-card wording, key glyph, theme settings and retry display. Name the operation: **Unlock screen**, **Unlock disk**, **Account password**, **Disk passphrase**, or **Security key PIN**. A wrong PIN is never reported as a wrong account password. Preserve fingerprint unlock where configured.

At boot, try the assigned USB filesystem for at most 10 seconds. Allow an immediate disk-passphrase choice during that wait. A valid `/keyfile` opens root automatically, then normal startup locks the desktop.

If USB unlock is unavailable or fails, offer either enrolled YubiKey and the disk passphrase. A recognized key may lead directly to its PIN/touch flow; **Use disk passphrase** remains available throughout. With no matching key, keep the passphrase prompt ready. Key insertion must not take focus from a partly typed passphrase.

The owner extended the earlier PIN-at-boot preference on 2026-10-25: support three configurable key policies. Method order is independent of this policy.

| Policy | YubiKey disk unlock | Screen key unlock |
| --- | --- | --- |
| Touch only | Touch, no PIN | Touch, no PIN |
| PIN once per boot | PIN plus touch | PIN plus touch until the first qualifying key authentication for this boot; touch only afterward |
| PIN every time | PIN plus touch | PIN plus touch on every key unlock |

Whether successful PIN authentication at disk unlock satisfies the middle policy's first screen unlock is awaiting owner confirmation. The proposed behavior is yes. After an automatic USB boot or a passphrase boot, no qualifying YubiKey PIN proof exists, so the first screen-key unlock requires PIN plus touch. Password unlock remains available and does not mark a YubiKey PIN as verified.

Implement these as separate disk-token and screen-credential policies. Never cache, forward or reuse the PIN itself. The middle policy may retain only a verified-authentication result for the current boot and user, in state managed by a trusted verifier. A user-writable marker is insufficient. Reboot clears that result; suspending or locking again does not. Cancelled or failed attempts cannot establish it. Define and test whether shell/service restart can restore this state without accepting a forged result; if not, require PIN again.

Disk FIDO2 enrollment records its PIN requirement. Changing a UI setting alone cannot remove or add that requirement. Policy changes must reconcile each key's actual credential/token settings through the installer or enrollment tool, preserve recovery slots, and refuse to advertise a mode that the enrolled credentials cannot enforce. Do not silently weaken polkit or SSH settings.

Keep the default-method preference in user settings. Enforce authentication policy through a root-owned PAM policy gate backed by a privileged verifier. Before allowing touch-only authentication, the gate checks trusted state bound to the current boot ID, target user and policy version. The UI cannot establish that proof or choose a weaker PAM path. Policy changes invalidate earlier proof. Do not leave an independently usable touch-only service as a bypass for the first-unlock or always-PIN modes.

USB boot remains automatic. Screen authentication is a separate explicit action, with account password always available. A plugged-in key alone never unlocks the screen.

Adding `pam_u2f` to the password PAM stack is smaller, but would make password availability depend on key prompts and timeouts. A separate key service keeps the paths clear.

Stock systemd FIDO2 boot support is a useful reference, but a crypttab change alone does not supply the requested custom UX and USB precedence. A new busybox FIDO2 shell hook would duplicate M4. Recommend the separate screen flow and M4 extension.

## Task 1: Agree on UX and enrollment policy

**Files:** This proposal, `plans/lock-screen.md`, and the M4 design/build documents after approval. No runtime files change in this task.

- [ ] Record configurable method order and all three key policies in the revised specs. Confirm whether boot PIN proof counts for the middle policy's first screen unlock. Show keyboard-only screen and Plymouth flows for password, key choice, PIN, touch, wrong/blocked PIN and missing key.
- [ ] Agree on a local-only first boot milestone. Recommend deferring remote-unlock while preserving its M4 protocol and later scope.
- [ ] Record each machine's root disk, USB identity, two screen registrations and two proposed disk tokens. Enroll each physical key separately on each machine; never infer key B's success from key A.
- [ ] Define acceptance examples: USB absent with key A, USB absent with key B, both keys present, password selected, and no hardware present.

## Task 2: Add a screen-key flow beside password authentication

**Files:** Proposed `lock/Service.qml`, `lock/LockView.qml`, `lock/manifest.json`, `lock/LockModel.js`, `tests/test_lock_model.js`, and an installer-owned key-only PAM service. Modify `install.py` and its tests. Capture and pin the installed Omarchy lock source version before editing.

The key-only service must contain the root-owned policy gate described above. Define its privileged-verifier interface and caller/session validation before implementing the UI. Its tests must reject forged or stale proof, another user's proof, a different boot ID, a changed policy version, and direct attempts to bypass PIN through another PAM service.

Build and test this task with fake PAM only. Task 3's turn ownership, cancellation and hardware-release tests must pass before enabling the screen-key flow or running any real-key screen test.

- [ ] Add a distinct `PamContext` for a key-only service. Password still uses `omarchy-lock-password`; the key service cannot silently request an account password. Only a successful result for the current lock attempt may call `finishUnlock()`.
- [ ] Prove that the unprivileged Quickshell PAM helper can read the required public U2F registrations. Do not assume access to root-only `/etc/fido2/fido2`. Test a separate root-owned, user-readable screen registration file with public credentials only; preserve the original file's `0600` mode. If a privileged broker is required, review that interface before proceeding.
- [ ] Support either registered screen key and the configured policy, with explicit keyboard method switching, cancellation, stale-result rejection and existing fingerprints. Specify PAM account checks as well as authentication success. Keep screen policy separate from polkit and SSH settings.
- [ ] Add tests for both configured defaults and every keyboard transition above, including method switching during PIN/touch waits, a missing key under key-first, normal password cursor editing, focus after failure, and `Escape` without a live key attempt left behind.
- [ ] Bound each key attempt and require a fresh user action to retry after failure or timeout. Do not repeat assertions automatically. Password stays available; failed key attempts must not become password failures. Touch-only mode must never request PIN or consume PIN retries. For PIN modes, preserve the two-wrong-submission limit and stop when remaining retries are unknown or at most three; read retry state only while owning the key and outside active PAM calls.
- [ ] Test fake PAM results, password with discovery unavailable, late success after cancellation, removal, touch timeout, wrong/blocked PIN, sleep/wake and multiple monitors. Test the middle policy's first and later unlocks, USB/passphrase boot, reboot reset, service restart, key A versus key B, forged state and failed attempts. A successful permitted PIN authentication establishes user-and-boot state, so either enrolled key may perform subsequent touch-only screen unlocks.
- [ ] Install through a versioned release. Verify actual shell service selection and IPC routing before choosing a clone ID. `omarchy system lock`, idle, suspend and startup must reach exactly one locker. Enabling `ntw.lock` cannot be assumed to redirect the built-in target.

## Task 3: Give screen-key authentication a safe turn

**Files:** `lib/turns.py`, `lib/keyuse.py`, `lib/auth_turn_cli.py`, the new screen controller and their tests. Change `lib/polkit_session.py` only where existing locked-session cancellation requires it.

This task also owns the new native screen-key verifier worker and its cancellation tests, with reusable libfido2 ownership primitives for the later M4 work. The privileged PAM policy gate must use this cancellable path. A stock PAM worker that keeps waiting after UI cancellation cannot satisfy this task.

Verify the screen credential's authentication assertion. Do not substitute a raw disk-unlock secret or the M4 secret-derivation output for screen authentication.

- [ ] Add a screen-unlock turn kind to validation, ordering, liveness and owner reporting. Hold it for the key attempt, not the whole locked session.
- [ ] Keep password submission outside the queue. Cancel or wait for existing key users with a visible explanation; never bypass a hardware owner to give the lock screen priority.
- [ ] On a password switch, focus and enable password entry immediately. Then request cooperative key-worker cancellation, track hardware release, clear pending key-attempt state and ignore late results. Do not admit another key operation while the old one remains active. Clear any transient PIN buffer as part of cancellation.
- [ ] Implement cooperative cancellation in the request-owning worker: interrupt the pending call, send cancellation on its existing device/channel, close it, acknowledge cleanup, then release the turn. Test bounded waits and a stuck worker. Forced termination is a final containment step, not proof that the hardware request was cancelled. Test that stalled cleanup retains exclusion until the worker is reaped and the affected device is unplugged and replugged. Software flags or a different device appearing cannot clear it.
- [ ] Connect cancellation to every lifecycle event listed above. Test automatic arming on lock appearance and display wake, PIN-before-touch where required, no arming while password input is active, Escape suppression across display wake until explicit selection or a new lock lifecycle, and no automatic retry loop after timeout.
- [ ] On each physical YubiKey, measure cancellation followed by a fresh authorized key operation. Require at most one second on a responsive device before rollout. Cover `Super+P`, Escape, screen blanking, rapid lock/wake cycles and both keys present; record timings and stop rollout if the target is missed. Do not consume PIN retries in the handoff measurement.
- [ ] Test pending polkit/SSH work when locking, orphaned helpers, waiter timeout and repeated cycles. A lock-screen touch must not approve a hidden privileged request.
- [ ] Run `make gate` and `make test`, including lock-model and fake concurrent-owner tests. Hardware checks remain a separate attended step.

## Task 4: Extend M4 boot unlock with USB-first fallback

**Files:** Proposed M4 paths `boot/crates/unlock-core/`, `boot/crates/keys/`, `boot/crates/luks/`, `boot/crates/plymouth/`, `boot/bins/auth-prompts-unlock/`, `boot/bins/auth-prompts-fido2/`, `boot/initcpio/`, `boot/units/`, `boot/plymouth/auth-prompts/`, plus installer tests. These paths are absent in the inspected checkout.

- [ ] Build M4's helper and coordinator against fake backends first. Add `USB check -> key choice/PIN/touch or passphrase -> unlocked` to the pure state machine. USB failure must not skip YubiKey fallback or cause endless retries.
- [ ] Add a cancelable USB-wait state with an immediate passphrase event. Test choosing password before the 10-second timeout. It must cancel USB work. All late USB results must not take over the password prompt.
- [ ] Read only the configured USB filesystem's keyfile, mount read-only, attempt the intended LUKS volume and unmount afterward. Never place the keyfile in the unencrypted boot image.
- [ ] Pass M4's disposable-LUKS proof with each physical YubiKey before enrolling either key on a root disk. Prove every offered policy, secret derivation and unlock through the proposed helper; stop on any failure. Only then enroll each key into a separate standard FIDO2 LUKS2 token/keyslot per machine with the selected policy. Preserve passphrase and USB slots. Keep M4's `io.systemd.cryptsetup` token format. The shared OTP update-approval secret is not a disk key.
- [ ] Bind each attempt to its token and current device identity. Support either key or both. Do not send PINs blindly to several devices. Preserve M4 retry limits, bounded calls and password fallback after blocked PIN, removal or device failure. Both PIN modes require fresh PIN authentication for YubiKey disk unlock after reboot; touch-only mode does not request one. A trusted middle-policy handoff may report successful PIN authentication to the screen verifier. It must never carry the PIN or raw disk-unlock secret.
- [ ] Port snapshot-overlay and resume support as M4 requires before changing hooks. The coordinator must be the sole root-unlock owner. Do not race it with `systemd-cryptsetup@root` or busybox `encrypt`.
- [ ] Test USB valid/missing/corrupt/wrong; each key; both keys; no key; wrong/blocked PIN; cancellation; removal during PIN/touch; console fallback after Plymouth failure; normal boot; hibernate/resume; and Limine snapshot boot. Test the chosen policy rather than relying on systemd defaults.

## Task 5: Prove each path and roll out separately

**Files:** `install.py`, release manifests, `machines/<hostname>.md`, and each machine repo's boot/lock records.

- [ ] Back up LUKS headers before and after enrollment. Keep protected copies on another recovery-accessible device; a backup only on encrypted root is insufficient. Retain a known-good boot image and passphrase path.
- [ ] Test screen unlock on Legion, then ASUS, then main. Verify both keys separately under all three policies and both default methods, entirely by keyboard. Also verify account password, configured fingerprints, cancellation and shell recovery. Repeat locking to prove first-versus-later PIN behavior and reboot to prove reset. Keep an authenticated recovery terminal during attended checks.
- [ ] Test local boot in the same order. Reboot each with USB, without USB using key A, using key B, and using only the passphrase. Schedule saved-work windows before rebooting.
- [ ] Confirm the desktop locks after each automatic disk unlock. Boot success is not permission to expose the desktop.
- [ ] Check upstream hook compatibility and built-in-or-module support, generated command lines and absence of plaintext unlock keys in boot images.
- [ ] Roll screen changes back through the release installer and restore exactly one working locker. Restore saved boot configuration and the known-good image for boot rollback. Revoke only a specifically identified new token/slot if needed; preserve passphrase and USB slots.

## Review Focus

1. Late key success after switching methods must not unlock a newer attempt. Task 2 cancellation tests cover it.
2. Hidden polkit/SSH work must not consume the screen-unlock touch. Task 3 contention tests cover it.
3. Two keys must not cause repeated PIN submissions or misleading retries. Task 4 selection tests and Task 5 attended checks cover it.
4. Normal boot must not conceal broken snapshot boot or resume. Tasks 4 and 5 test both before migration.
5. Public registrations must remain non-writable by the user; missing registrations must not block password. Task 2 installer/PAM tests cover both.

## Evidence and decisions still needed

Local references are the linked M4 and lock documents, `plans/security-locked-and-remote.md`, `lib/turns.py`, `lib/keyuse.py`, `install.py`, and the installed lock service/view/manifest and `omarchy-lock-password` PAM service.

Systemd documents `hmac-secret` enrollment, independent PIN/presence options and limits on identifying multiple tokens. Crypttab documents removable keyfiles and FIDO2 acquisition. These support the proposal; they do not prove the custom coordinator or UX exists. See [systemd-cryptenroll](https://www.freedesktop.org/software/systemd/man/latest/systemd-cryptenroll.html) and [crypttab](https://www.freedesktop.org/software/systemd/man/latest/crypttab.html).

Before implementation, approve the local-first M4 scope and validate lock-service routing, PAM-helper registration access, and trusted first-authentication state. Configurable method order and three key policies are owner-requested; the middle policy's boot-to-screen boundary awaits confirmation. This remains an implementation roadmap, not authorization to change those auth paths now.
