---
kind: spec
status: active
owner: ntw
created: 2026-11-13
last_verified: 2026-11-13
---

# Keep ordinary SSH login and remote root approval on one connection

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

Inspection suggests that existing private-master checks assume an exclusively owned control socket. Verify that assumption while implementing the borrowed ownership model. Existing checks must not be satisfied with fabricated identity or process metadata.

Native broker authority remains unchanged. If inspection proves that native changes are necessary, record the reason and revise the implementation scope before deploying.

## Acceptance and rollout

Tests must cover configured touch-only identity selection, persistent connection reuse, delayed root authorization, connection loss, forwarding cleanup, concurrent sessions and refusal after an uncertain outcome. Root invocation must never reconnect or authenticate SSH.

Run the Python gate and project suite before committing. Review the transport changes before installing. Preserve the currently installed release for rollback. Live checks must serialize hardware-key use and root approval.

This extends the [ordinary SSH design](2026-11-06-ordinary-ssh-root-approval-design.md).
The [implementation plan](../plans/2026-11-13-unified-ssh-touch.md) tracks the work.
