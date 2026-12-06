---
kind: spec
status: retired
owner: ntw
created: 2026-11-13
last_verified: 2026-11-13
---

# Keep ordinary SSH login and remote root approval on one connection

> **Retired 2026-12-05.** This describes the privilege broker, seat signer or patched OpenSSH, whose source was removed in commit 9955e36. Links into `lib/`, `bin/`, `privilege/` and `ssh/seat-agent/` point at files that no longer exist; read them at commit 5b8b864. Seat SSH signing and remote approval now live in remote-approval: `/mnt/work/projects/remote-approval/docs/architecture/README.md`. Current state here: [the retirement plan](../../../plans/2026-11-29-legacy-privilege-retirement.md).

Ordinary SSH must keep the owner's configured touch-only login and carry remote root approval over the same authenticated connection.

The owner approved this approach on November 13 after comparing it with retaining a separate approval connection.

## Required behavior

`ssh machine` uses the configured login identity and existing connection reuse. It adds a unique approval socket and the installed target login helper. Login alone opens no root route and requests no root signature.

`pkexec-queued` opens the existing bounded root route on demand. Broker traffic uses channels on the authenticated login connection. It cannot start another SSH authentication. Root enrollment, command binding, hardware approval, expiry, target signatures and verified outcomes remain required.

Closing a login removes only its own forwarding and session resources. It never closes the owner's persistent SSH master. A lost or replaced connection refuses further approval traffic. An uncertain command outcome cannot trigger a retry.

The desktop SSH helper selects the installed SSH integration when available. Its fallback remains system OpenSSH when the integration is absent. Unsupported SSH invocations retain ordinary passthrough behavior.

## Approaches

The selected approach separates login credentials from root authorization and borrows the login transport for approval traffic. It requires explicit transport lifetime and ownership checks.

Updating the separate approval connection to use a touch-only identity would be smaller. It would retain duplicate SSH connections and possible extra touches, so it does not meet the selected behavior.

## Implementation constraints

The current carrier forces the enrolled identity and disables connection sharing. The root runtime also creates a separate checked master. Both paths must change before the work can be accepted.

The native seat service requires the dedicated master's exact command line. Add a version-two borrowed transport record rather than fabricating version-one identity or process metadata. Keep the version-one verifier unchanged.

The new record retains the existing private runtime files, process identity, socket device and inode, boot identity, route key and deadline. It adds `transport:"borrowed"` and an absolute `borrowed_control` path. Its deadline is at most ten minutes.

The native verifier checks non-writable parent directories, a private socket, the kernel-reported peer user, the installed SSH executable and a fixed no-authentication control check. It also requires the live master to hold the listener whose filesystem inode and mount device match the published socket. Linux socket diagnostics provide that identity even when OpenSSH publishes its socket through a temporary hard link. This also supports persistent masters that inherit their listener after a fork. The dedicated command-line equality check remains required for version-one records.

The root signing identity remains enrolled and independent of the login identity. Native broker command authorization and target-signed outcome verification remain unchanged.

## Acceptance and rollout

Tests must cover configured touch-only identity selection, persistent connection reuse, delayed root authorization, connection loss, forwarding cleanup, concurrent sessions and refusal after an uncertain outcome. Root invocation must never reconnect or authenticate SSH.

Run the Python gate and project suite before committing. Review the transport changes before installing. Preserve the currently installed release for rollback. Live checks must serialize hardware-key use and root approval.

This extends the [ordinary SSH architecture](../_archive/retired-privilege-20261201/architecture/ordinary-ssh.md).
The implementation plan is retired; the [ordinary SSH architecture](../_archive/retired-privilege-20261201/architecture/ordinary-ssh.md) describes what was built.
