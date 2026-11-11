---
kind: spec
status: active
owner: ntw
created: 2026-11-06
last_verified: 2026-11-06
---

# Root approval from an ordinary SSH session

Keep the ordinary SSH shell alive and open a short approval scope only when the user requests root. This is the recommended design for [roadmap item 1](../../plans/README.md). The owner authorized work on roadmap items 1–4.

On-demand entry is the implementation default because it preserves the ordinary SSH lifetime. The owner may still steer the optional behavior choice. This choice grants no new root permission.

## Current constraints

The installed broker supports a checked connection, paired route, seat inbox, and target-local `enter()` around a command. An ordinary process outside that scope classifies as local. Opening a route alone does not make its shell remote.

Existing interactive scopes expire within their route lifetime and allow one active scope per route. Automatically wrapping a normal login shell would impose those limits on SSH. The proposed design leaves the login shell outside the scope and serializes only individual elevation requests that share a route.

The alternative is automatic entry into the existing bounded approval shell. It is smaller but keeps the ten-minute and single-session limits. The owner can still choose that alternative. This implementation uses on-demand root entry as the normal-SSH default.

## Proposed user flow

The user types the normal `ssh` command on main, Legion, or Asus and connects as `ntw` to an enrolled target. The ordinary shell keeps its normal lifetime. Its hint-selected `pkexec-queued <command>` requests are approved on the originating enrolled seat.

This is per-invocation routing, not a mandatory policy for every SSH-session descendant. A hint that is absent or cleared before selection deliberately retains existing local authentication, which still requires its normal credentials. Other SSH users, unrelated hosts, and unsupported SSH forms keep their ordinary behavior.

A release-installed client launcher handles `ssh HOST`, `ssh ntw@HOST`, and their ordinary command operands for enrolled hosts. Initially, it supports `-t`, `-tt`, `-T`, `-l ntw`, and the enrolled port through `-p`.

Unknown options, other users, subsystems, and unrelated hosts pass unchanged to `/usr/bin/ssh` and are not advertised as approval-enabled. The launcher preserves SSH command-operand shell semantics, terminal behavior, stdout/stderr, and exit status. Existing `/usr/bin/ssh` administration and private privilege passengers remain explicit paths.

An explicit seat/key preference may nominate an enrolled route. It cannot establish authority or prove connection origin. The design adds no key probing or automatic retry on another seat. A locked or unavailable selected seat produces a clear refusal.

## Reuse the existing command authority

The source launcher selects its root-enrolled local seat and a configured enrolled key. It creates private per-session endpoints and a fresh session nonce, then starts a user frontend tied to the ordinary SSH process.

It invokes a fixed target-side user login helper with bounded public selectors. That helper validates selectors against root-owned enrollment, leaves the login shell unscoped, and supplies a bounded advisory session hint to descendants. The hint does not prove authenticated connection origin or root authority.

A private reverse Unix socket travels over the ordinary SSH carrier. It carries bounded acquisition and release messages, public route selectors, and completion observations. It never carries commands, credentials, approval signatures, or program output.

In `pkexec-queued`, broker classification still runs first. An existing remote scope uses its current queued path. A local classification with a session hint enters the new on-demand adapter. An invalid or unavailable hinted session refuses instead of reaching local Polkit.

A local classification without a hint keeps its existing local-authentication behavior. That is a fresh local request, not fallback from a failed remote request. Once an invocation selects on-demand remote handling, every setup or classification failure refuses.

The on-demand adapter validates enrollment, session binding, and private endpoint before asking the source frontend to acquire the route. The source separately opens the existing checked privilege connection and uses the existing paired-route/inbox operation. It does not adopt an ordinary SSH master. A bounded user lock serializes the complete acquisition, command, and release cycle for the same route across SSH sessions.

The target then calls the existing local `enter()` around the target-local queued `run` command. Here the target is `enrollment.local_machine`, requester equals target, and seat is the source machine.

This is the same target-side composition used by `ProductionPrivilegeRuntime.remote_entry()` after it checks the incoming selectors. No new target-aware root protocol is needed. The resulting scoped child is the native requester. Its output returns through the existing proxy to the original SSH caller. Process Details must describe that child and its ancestry without claiming that the unscoped shell was adopted.

The transient entry runs the fixed user helper with stdin connected to `/dev/null`. It therefore selects the existing PIPES topology even when the ordinary SSH session has a terminal. Root-command argv remains separate from the helper selectors.

Selecting PTY because the caller has a terminal would merge stdout and stderr and break redirection. This feature does not expand the current root-command policy, stock environment, cwd `/`, or closed root-command stdin.

Root enrollment, kernel process/scope checks, signed target challenge, existing PIF exchange, and fresh hardware approval remain authoritative. Environment hints and the reverse socket only coordinate the request. Private checked transports keep `ClearAllForwardings=yes`; they do not carry the new reverse socket.

## Ownership and failure behavior

The frontend owns only routes it creates. A pre-existing route is refused; it is not adopted, renewed or closed. The normal SSH carrier and shell remain independent of the checked privilege connection and approval deadline.

The fixed target helper reports a bounded per-attempt completion observation through a private control endpoint, never stdout/stderr. It binds the session and attempt nonce, route, root request ID, reported result, and output-drain state. The target parent supplies `output_complete` only after the existing terminal proxy returns and drains its streams.

Before release, the source independently verifies the matching terminal outcome through existing `ProductionStatusResolver` and `StatusRecoveryClient.recover`. The user report never changes or supplies native outcome authority. Missing, mismatched, or unknown observations/status refuse eager release.

A fixed-helper refusal report before submission can cancel only the frontend's own newly created lease as user cleanup. It is never published as a native NotStarted record. If submission may have occurred, the native terminal check remains required. Route close is active teardown, not a busy check.

An unknown result, lost control connection, or incomplete drain must not trigger eager close, counter changes, or command replay. Retain the exact request ID when available. Leave unresolved native work to its existing bounded cleanup and status path.

Reverse endpoints use private user-owned paths, bounded framing, explicit readiness, session-lifetime checks, and exact owned-socket cleanup. No unknown socket is unlinked. The design introduces no general remote execution, root listener, new root authority, enrollment rotation, or installation framework.

## Required tests

- A normal long-lived SSH shell survives multiple separate elevation cycles and approval-route expiry.
- Repeated root commands receive fresh approvals and preserve stdout, stderr, exit status and requesting-process provenance.
- Two SSH sessions requesting the same route serialize without closing each other's scope; different routes retain their own ownership.
- Missing, malformed, stale or substituted hints and sockets cannot establish authority or fall back to local authentication after remote routing is selected.
- Lock, expiry, cancellation, disconnect and uncertain completion preserve existing no-replay and durable-outcome rules.
- Existing ordinary SSH arguments and non-enrolled calls remain intact. Any unsupported form is documented and never misrepresented as approval-enabled.

## Implementation plan

The [implementation plan](../plans/2026-11-06-ordinary-ssh-entry-implementation.md) assigns source, target, packaging and integration work.

## Source references

- [Installed operating boundary](../architecture/remote-privilege.md), [deployment evidence](../architecture/remote-privilege-deployment.md), and [remaining needs](../context/intent-map.md).
- [Route and remote-entry composition](../../lib/privilege_cli_runtime.py), [interactive entry](../../lib/privilege_interactive_runtime.py), [terminal proxy](../../lib/privilege_terminal_proxy.py), and [queued runtime](../../lib/privilege_queued_runtime.py).
- [Current wrapper](../../bin/pkexec-queued), [scope classification](../../lib/privilege_router.py), [checked SSH transport](../../lib/privilege_ssh.py), and [native scope](../../privilege/native/scope.cpp).

## Adversarial Review

A November 6 documentation/design review requested explicit interception, supported SSH forms, PIPES/closed-stdin entry, and bound completion/release behavior. Those details are stated above.

The review's concern that a new target-aware root protocol was required was retracted after checking the existing target-side `remote_entry()` composition. A focused recheck found no remaining authority bypass under the explicit per-invocation policy. The document distinguishes an absent hint before selection from forbidden fallback after selection. The implementation default is an engineering choice under the authorized roadmap; no live acceptance is claimed.
