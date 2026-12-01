---
kind: architecture
status: retired
owner: ntw
created: 2026-11-07
last_verified: 2026-11-16
---

# Ordinary SSH uses a separate scope for each root request

> **Retired 2026-12-01.** This describes the privilege broker, seat signer or patched OpenSSH, whose source was removed in commit 9955e36. Links into `lib/`, `bin/`, `privilege/` and `ssh/seat-agent/` point at files that no longer exist; read them at commit 5b8b864. Current state: [the retirement plan](../../../plans/2026-11-29-legacy-privilege-retirement.md).

A plain `ssh ntw@target` session can ask for root on the target, and the owner approves it on the machine they are sitting at. The login uses the owner's configured touch-only identity and normal connection reuse. Root approval traffic rides on that same authenticated connection, so a root request never opens or authenticates another SSH connection.

The ordinary login shell keeps its normal lifetime. Each root request still needs existing broker policy and a fresh hardware approval. A successful SSH login grants no root permission.

That handoff is drawn in [the handoff pictures](../../../diagrams/README.md).

## The launcher supplies routing context without granting authority

The release-installed `ssh` launcher handles ordinary `ntw` calls to enrolled hosts. It supports `ssh HOST`, `ssh ntw@HOST`, command operands, `-t`, `-tt`, `-T`, `-l ntw` and `-p PORT`. Unknown options, repeated user or port options, other users and unrelated hosts pass unchanged to `/usr/bin/ssh`.

The launcher asks `ssh -G` for the host's resolved hostname, port and `ControlPath`. It handles the call only when that hostname and port match an enrolled target route whose seat is the local machine. The key label comes from `OMARCHY_PRIVILEGE_SSH_KEY` and defaults to `0407`. A host with no `ControlPath`, or `ControlPath none`, passes through to `/usr/bin/ssh` unchanged.

The launcher keeps the owner's configured login identity. When the ordinary master is already running, it adds one reverse forwarding for this login with `ssh -O forward`. It then runs the login as a passenger on that master, using a fixed client that cannot authenticate. When no master is running, the login starts with `ControlMaster=auto` and `ExitOnForwardFailure=yes`, using normal configured authentication.

A private reverse Unix socket carries bounded acquisition and completion records. Each login gets its own socket, named from a fresh session nonce. The socket carries no commands, credentials, approval signatures or program output. A private session hint nominates the route; root enrollment and native checks establish authority. The target validates enrollment and socket/session bindings before creating a transient scope.

The seat and target can have different policy generations. The session hint correlates the source control exchange; it does not set the target's policy generation. Native inbox setup uses the target generation from the exact root-owned route, key and broker mapping. It leaves the seat's local authorization policy unchanged.

The normal shell remains outside that scope. Only the individual hinted `pkexec-queued` invocation enters the existing command-approval path. The original requester keeps its output and exit status. When a refused or failed root request carries a bounded diagnostic, the target entry prints it to stderr as `privilege-seat: <diagnostic>` and keeps the original exit status.

## Root approval borrows the ordinary SSH connection

Start at the launcher and follow the OpenSSH master to the login shell. Then follow the command path from `pkexec` through the entry point to the broker and approval seat.

[![Ordinary SSH components and the separate root approval path](../../../diagrams/ordinary-ssh/container-ordinary-ssh.svg)](../diagrams/ordinary-ssh/container-ordinary-ssh.svg)

[![PNG of the ordinary SSH container](../../../diagrams/ordinary-ssh/container-ordinary-ssh.png)](../diagrams/ordinary-ssh/container-ordinary-ssh.png)

The first part shows how the login starts or reuses a master. Below it, the root command enters the inbox and the seat approves that command. The reverse socket carries acquisition and completion records. Output uses its own attachment.

[![Ordinary SSH login followed by one root request](../../../diagrams/ordinary-ssh/sequence-ordinary-ssh.svg)](../diagrams/ordinary-ssh/sequence-ordinary-ssh.svg)

[![PNG of that root request](../../../diagrams/ordinary-ssh/sequence-ordinary-ssh.png)](../diagrams/ordinary-ssh/sequence-ordinary-ssh.png)

The source opens the root route through a borrowed connection instead of its own private master. The borrowed provider never starts SSH authentication. It checks the ordinary master with `ssh -O check` through a fixed client that disables every authentication method, agent and proxy, with a five-second limit. It then records the master's process, the user, and the control socket's device and inode. A missing, replaced or foreign master refuses the request; nothing reconnects.

A borrowed lease lasts at most 600 seconds, the native limit. The source opens each route with a 300-second lifetime. Every managed runtime directory is created and checked at mode 0700, one level at a time, so the caller's umask cannot leak in.

The connection record uses version two, with `transport:"borrowed"` and the absolute `borrowed_control` path. The native seat verifier checks a version-two record without trusting its claims:

- The control path's parent directories are not writable by others, and the socket is mode 0600.
- The kernel-reported peer is the expected user.
- The master's `/proc/PID/exe` has the same digest as the installed `/usr/bin/ssh`.
- The live master holds the listening socket whose filesystem inode and mount device match the published path. Linux socket diagnostics supply that identity. This covers OpenSSH publishing its socket through a temporary hard link, and a persistent master that inherited its listener after a fork.
- A fixed no-authentication control check succeeds.

Version-one records for private masters keep their exact command-line check unchanged.

The root signing identity stays the enrolled key, independent of the login identity. Broker command authorization and target-signed outcome checks are unchanged.

## Closing a login removes only its own forwarding

When the login ends, the launcher cancels its own reverse forwarding with `ssh -O cancel`. It never closes the ordinary master. A separate watcher process holds the cancel command. If the launcher dies, the watcher waits for it to exit, then tries the cancel up to three times with a five-second limit each. If cleanup fails, the watcher writes a status file next to the source socket. The launcher waits up to 16 seconds for the watcher before reporting that cleanup is still pending.

A route open that is proved to have left nothing behind also releases its borrowed runtime record. A failed release reports incomplete cleanup and blocks the next open. Uncertain outcomes keep their recovery state.

## Selection and cleanup preserve uncertain outcomes

Existing remote scopes retain their broker path. A local classification with a hint selects the on-demand adapter. Once selected, malformed context or unavailable routing refuses; it cannot silently fall back to local Polkit or another seat. A request without a hint keeps the existing local authentication path.

A per-route user lock under `/run/user/UID/omarchy-privilege-ssh-locks` serializes requests from different SSH sessions to the same route. A waiting session gives up after ten minutes or when its carrier ends.

Completion observations do not replace verified native status. Uncertain commands are never replayed. Cleanup can close a fresh owned route on abort before target readiness, or an owned route after validated completion. Once readiness may have reached the target, unresolved work retains its bounded status and cleanup path.

When requester and target are the same machine, completion recovery uses that broker's live native requester proof. That proof verifies the target's current policy and durable submission. The target's signed challenge and answer retain the same exact generation. The seat's separate counter is not substituted for it. Routes with a different requester retain explicit generation constraints.

The source listener owns a non-daemon server worker. Teardown shuts down its accepted sockets, then waits for in-flight acquisition and cleanup before removing the listener. This prevents abandoned cleanup. Route opening over a borrowed connection does not authenticate, so it no longer waits on a key dialog. The private connection path, which explicit CLI callers still use, keeps its cold-start allowance of up to 240 seconds.

Coordinator state transitions claim each route close once. Runtime and native-status calls stay outside that state lock. An unfinished or failed close cannot acknowledge release or permit reuse.

A typed refusal before any route open can leave the same listener available for a fresh request. A generic transport failure or unsuccessful open does not prove absence. It retains unresolved state and blocks reuse. Neither case replays a command.

## Cancellation after PIN entry ends the request and keeps the shell

Cancelling a root card, before or after the PIN is entered, returns exit status 69 to the SSH caller. The login shell survives, and the route and authentication queue empty. A fresh, distinct request in the same shell then works normally. The native mechanism that keeps cancellation live during the hardware touch is described in the [remote privilege architecture](remote-privilege.md#post-pin-cancellation-stays-bound-through-hardware-signing).

## Desktop and shell entry select the same launcher

The desktop SSH helper picks the installed launcher when it is present and falls back to system OpenSSH otherwise. A managed Bash initializer puts a directory holding only the SSH launcher first on `PATH`, before the noninteractive early return. Existing terminals need a new shell to pick this up. Both scripts live in the `machine-configuration-omarchy-main` repository, not here.

## Physical acceptance covers main as the approving seat

With main as the approving seat and key 0407, root commands from ordinary SSH sessions passed to basement and to Legion over the borrowed connection. In both cases the master's PID was unchanged afterwards. Post-PIN cancellation followed by a fresh approval passed main-to-Legion. The [rollout record](../../../proof/2026-11-13-unified-ssh-touch-rollout.md) and [cancellation record](../../../proof/2026-11-07-ordinary-ssh-cancellation-acceptance.md) hold the exact versions, markers and limits.

These cases remain open:

- Asus as the approving seat. Legion approved a basement command with key 0406 on 2026-11-14.
- Asus as a target. Three checks on 2026-11-15 exceeded the two-second window and never opened a card. A fourth check on 2026-11-16 passed the five-second admission, opened a card, and was cancelled one second later. All four ended unknown, exit 69. None was replayed.
- Key 0406 on routes other than the November 14 passes.
- Remote approval with key 0408.
- Fresh hardware-key SSH login followed by a root request.
- Concurrent queue progression, expiry, disconnect and a locked seat.
- Crash and reboot behavior.

The [roadmap](../../../../plans/README.md) orders these cases.

The [deployment architecture](remote-privilege-deployment.md) holds installed artifact identities.

## Evidence

- Code: [launcher and source coordination](../../lib/privilege_ssh_client.py), [borrowed connection](../../lib/privilege_borrowed_ssh.py), [connection records](../../lib/privilege_connection.py), [session hint](../../lib/privilege_ssh_session.py), [target entry](../../lib/privilege_ssh_entry.py), [native borrowed verifier](../../privilege/native/seat_inbox_master_backend.cpp), [wrapper](../../../../bin/pkexec-queued) and [packaging](../../../../install.py).
- Tests: [launcher and coordinator](../../tests/test_privilege_ssh_client.py), including `test_cold_carrier_uses_normal_configured_authentication_and_reverse_socket`, `test_local_openssh_master_reuses_authenticated_connection_and_cancels_forward`, `test_forward_and_cancellation_name_only_the_session_socket` and `test_refused_open_surfaces_an_incomplete_borrowed_record_release`; [borrowed runtime](../../tests/test_privilege_borrowed_ssh.py); [connection records](../../tests/test_privilege_connection.py), including `test_expired_borrowed_master_refuses_to_bind_a_replacement_master` and `test_borrowed_ensure_opens_a_lifetime_that_allows_the_requested_command`; [target entry](../../tests/test_privilege_ssh_entry.py); [session hint](../../tests/test_privilege_ssh_session.py); and [repeated-request and teardown composition](../../tests/test_privilege_ssh_acceptance.py), including `test_disconnect_after_ready_never_eagerly_closes_unknown_native_work`.
- Source: `679c7a2` adds ordinary SSH entry; `452ff75` keeps post-PIN cancellation; `e0a14cc`, `42fc1cd`, `daec305` and `cf2c66b` add and harden the borrowed connection; `d83d4ce` keeps root-entry diagnostics.
- Verified 2026-11-14 by source inspection. No new physical test ran for this update.
