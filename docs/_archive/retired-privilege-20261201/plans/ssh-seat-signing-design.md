---
kind: spec
status: retired
last_verified: 2026-11-02
---

# Approve remote SSH logins at the owner's seat

> **Retired 2026-12-05.** This describes the privilege broker, seat signer or patched OpenSSH, whose source was removed in commit 9955e36. Links into `lib/`, `bin/`, `privilege/` and `ssh/seat-agent/` point at files that no longer exist; read them at commit 5b8b864. Seat SSH signing and remote approval now live in remote-approval: `/mnt/work/projects/remote-approval/docs/architecture/README.md`. Current state here: [the retirement plan](../../../plans/2026-11-29-legacy-privilege-retirement.md).

Use a dedicated, destination-constrained signing agent at the owner's seat for each explicitly started remote job. Keep agent forwarding disabled by default. This design extends [the mesh design](ssh-mesh-design.md). Implementation follows the reviewed phase plan; live configuration changes need separate approval.

Owner approved this design on 2026-10-20, with configurable expiry. The [feasibility report](ssh-seat-signing-feasibility.md) established the narrow OpenSSH hook. The [architecture](../docs/_archive/retired-privilege-20261201/architecture/seat-signing.md) now records completed job/session implementation and inactive release preparation.

Production implementation now includes pinned job policy, labelled prompt cleanup, direct remote
transfers and optional inactive release packaging. Evidence remains simulated: fake keys and
disposable localhost SSH endpoints, plus production artifact metadata checks. The
[live-validation runbook](ssh-seat-signing-live-validation.md) keeps the direct laptop baselines,
both physical seat matrices and desktop acceptance pending. Later dated machine records supersede blanket no-install claims for their named operations. They do not establish this complete physical matrix. New live changes require their own supervised rollout.

## Required behavior and current evidence

The owner must be able to run the laptop's own SSH from omarchy-main, approving PIN and touch on main's 0407. This includes laptop → main and laptop → basement, with file contents traveling directly from laptop to basement. Sitting at the laptop must give the same behavior with 0406: direct logins to main and basement, plus main's own onward SSH. The basement can remain a destination without an unattended key plugged into it.

These are new requirements beyond the original design's ProxyJump recommendation. Ordinary direct logins and ProxyJump remain available. The original requirement to carry a key when sitting at the basement remains unchanged.

The owner reports that main and basement accept both verify-required `ssh:ntw` keys. Laptop has main/basement aliases and `Match yk-has-cred` selection. Laptop → main and laptop → basement have never been tested. Both require an announced PIN-and-touch test at the laptop before this feature is considered usable.

The previous forwarding attempt was reverted, including both SSH configs and temporary agents. Its askpass showed no destination and reported “unknown”; signing failed with “agent refused operation.” Do not repeat it or claim its precise failure cause is known. The current askpass explicitly refuses agent confirmations and finds labels through the parent SSH's turn entry. An agent is a different caller and needs its own supported context path. See [askpass behavior](../ssh-askpass/README.md), `lib/askpass.py` and `lib/gate.py`.

## Compare three approaches

| Approach | Meets remote machine's own SSH requirement? | Decision |
|---|---|---|
| Confirm-and-label agent with verified destination constraints | Yes. Remote SSH connects directly; signing stays at the seat. Requires agent-aware queue and dialogs. | Recommended, with a dedicated agent per job and a small OpenSSH integration hook. |
| ProxyJump or a local SSH using a ProxyCommand transport | Signing remains at the seat, but the seat's SSH is the final client. A transport alone does not move signing for a remote SSH process. | Keep for ordinary interactive access. Does not satisfy the requested onward workflow. |
| Separate signing service reached over SSH | Can satisfy it through an agent-compatible adapter. Must still validate SSH authentication data and host bindings. | Defer. Adds service authentication, lifecycle and protocol work without removing the hard agent work. |

A plain confirm wrapper around a general agent is insufficient. Remote environment labels cannot establish the destination, and a global “current job” variable can label concurrent requests incorrectly. Upstream agent code also omits destination information in its PIN prompt. The implementation must carry structured context across every prompt phase rather than scrape prompt text. See [OpenSSH agent source](https://github.com/openssh/openssh-portable/blob/master/ssh-agent.c).

## One temporary agent per remote job

Call the seated machine S, the machine running onward SSH R, and the destination D. These letters describe roles, not new host aliases.

1. The owner starts a proposed job launcher on S, naming R, the permitted destination users/hosts, and the remote command. These are proposed interfaces, not installed commands.
2. The launcher establishes the outer S → R login with the existing local key flow and agent forwarding off. It verifies R through pinned host keys. Both S → R connections need immutable context naming S as requester, the resolved user and pinned R as destination, the local key, job ID and submitted command. Confirmation where used, PIN, touch, retry and queue cards must all show that context. Extend the local prompt path where necessary; its current labels alone do not satisfy this requirement.
3. It starts a private job agent on S with only the selected key handle. It records a random job ID, R's pinned identity, allowed D identities/users, the submitted command and a monotonic expiry. The owner can configure the lifetime per job; the default is ten minutes, with no automatic renewal. The launcher shows the selected lifetime before starting the job.
4. A separate, non-multiplexed SSH job connection forwards only that agent socket to R. The outer authentication must use the direct local key, not the newly forwarded agent. Its command runs a remote launcher that exposes the socket only to this job's child process tree.
5. R's onward SSH offers the seat key through this socket. An explicit per-invocation client profile selects the agent and public identity, bypasses hardware-based `yk-has-cred` selection for this operation, and disables fallback to R's physical key or other agents. Leave ordinary host profiles alone.
6. The seat agent checks each sign request, takes the seat's auth-turn, asks for labelled confirmation, PIN and touch, then returns the SSH signature. PIN and hardware access stay on S. R receives neither the PIN nor private key material.
7. Job exit, disconnect, explicit cancel, session lock or expiry stops signing and removes the local socket and agent. Expiry is checked again before returning a signature. Remote sockets become unusable when the forwarding connection dies.

The default job permits one successful onward authentication. A job needing several logins must declare a bounded count and allowed destinations up front. Every authentication still needs confirmation and the key's required verification/presence. Do not silently cache a PIN or reuse authorization for a different request.

The configured deadline limits new signatures. It does not terminate an SSH connection already authenticated. The launcher terminates its managed remote job on cancellation where possible, but a disconnected or compromised remote process can outlive it. State this limitation in the job UI. Do not promise that removing an agent revokes an existing shell.

## Bind labels to authentication, not remote claims

Use OpenSSH's destination restriction and session-binding machinery. Allow only the declared first hop R and specific R → user@D edges. Store and match pinned host keys, including explicit aliases, rather than trusting DNS names. A changed host key blocks the job until separately verified. Refuse unsupported clients, missing bindings, extra hops, other users, unlisted keys and non-SSH signing requests.

The final destination and username must match the actual SSH user-authentication payload and bound session. Standard request strings and a remote command-line label alone cannot prove them. Preserve OpenSSH's validation engine instead of implementing new cryptographic checks. See [destination restrictions](https://www.openssh.org/agent-restrict.html), [agent protocol](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.agent), and [ssh-add destination constraints](https://man.openbsd.org/ssh-add).

R's label means “delegated through this verified machine.” It does not prove which process on R requested signing. OpenSSH documents that a compromised delegate can relay its allowed agent access. Processes with R's user privileges, and root on R, can potentially use the socket. The socket scope, short lifetime, signature count and confirmations reduce that exposure; they do not isolate mutually hostile programs sharing an account.

Show this context on confirmation, PIN, touch, retry and queue cards:

```text
Approve SSH requested through omarchy-legion-laptop
Destination: ntw@omarchy-basement
Key and approval location: 0407 on omarchy-main
Job: <id>; expires: <time>
Submitted command: <escaped, bounded command text>
```

The command is the owner's submitted job description, not a cryptographically verified restriction on the resulting SSH session. SSH authentication does not sign the later exec command. Show that qualification in the expanded details. Escape control characters and truncate visibly. Omit secret arguments from submitted descriptions and logs.

Unknown requester, destination or user means refuse before any PIN field or device access. Missing command text may read “interactive shell” only when the launcher explicitly created such a job. Never fall back to “unknown,” “unverified host,” a misleading inherited label, or an unlabelled terminal PIN prompt in this workflow.

## Integrate the agent with auth-turn and askpass

Use a dedicated OpenSSH-based agent with a narrow integration hook that publishes validated signing context before confirmation and carries it through PIN and touch. A wrapper may manage its lifetime and sockets, but a text-only askpass wrapper is not the signing authority. Keep the system agent unchanged. Package any modified helper through the repo's release installer.

The hook must expose one immutable request record per signing operation, keyed by job ID, agent PID/start time and a fresh request ID. Askpass resolves that record through a local, same-user channel; it must not accept destination facts from remote environment variables. Serialize requests in the agent and use authenticated local request identifiers to prevent cross-job label substitution. Treat compromise of the seated account as outside this protection.

Register a seat-side auth-turn before any hardware probe or signing call. Hold it across confirmation, PIN, touch and cleanup. Extend the existing display-only askpass to recognize this agent request type instead of looking for a parent SSH. Remote SSH config parsing cannot serialize access to S's key; the agent must do that on S. The new workflow must fail closed if context or queue admission fails, even though the existing generic SSH gate allows SSH to continue after some gate errors.

Wait while polkit or another key operation is pending. Never probe a YubiKey to construct labels or identify the request. Handle cancellation, timeout, wrong PIN and agent death without retry loops, stale dialogs, leaked PINs or hardware overlap. Request-local PIN state is cleared after signing. Confirm that verify-required and presence remain enforced end to end.

## Preserve routing and root restrictions

Initial supported jobs use `ntw` only. Example paths are main → laptop → main/basement with 0407, and laptop → main → laptop/basement with 0406. This includes a destination equal to the seated host, so the return-to-seat path needs explicit testing rather than an assumption.

No root destination is allowed through this delegated agent. Basement root remains allowed only from `100.64.0.10`, omarchy-main. Do not widen its `from=` restriction, add laptop root access, or route laptop-originated root requests through main to evade that boundary. Keep existing root forwarding prohibitions. This feature changes no authorized-key list or server authentication requirement.

Disable forwarding on onward connections and reject additional delegation. Use job-specific client settings and sockets, with no default `ForwardAgent yes`, global `SSH_AUTH_SOCK` export or shared ControlMaster. Prevent existing multiplexed connections from bypassing the job's chosen agent or retaining forwarding afterward. See [SSH client forwarding and multiplexing settings](https://man.openbsd.org/ssh_config).

## Validate feasibility before rollout

After owner approval, first inspect installed OpenSSH versions and their matching source. Upstream references establish the protocol design, not the installed implementation. Prove the smallest agent hook and labelled dialog path before writing the full launcher. If this requires a broad OpenSSH fork, stop and return the maintenance cost to the owner for a new decision. Do not substitute unrestricted forwarding.

1. Use fake agents, keys and dialogs to test binding validation, expired jobs, signature budgets, forged labels, missing context, wrong users, extra hops and concurrent requests. Verify that every denial occurs before hardware access.
2. Test cancellation, lock, polkit waiting, agent crash, disconnect, retry and cleanup. Confirm no PIN reaches argv, logs, persistent storage or the remote host. Test hostile command descriptions and process-ID reuse.
3. Announce and run the two outstanding direct laptop logins, separately, with PIN and touch at the laptop. Check for existing masters and use a dedicated fresh connection so reuse cannot hide authentication. Verify requester, user and destination on every prompt phase for both S → R connections, including retries and queue cards.
4. Announce and test main → laptop → main and basement with 0407. Repeat laptop → main → laptop and basement with 0406. Confirm every prompt's requester, user, destination and key. Prove no touch is needed at the unattended machine.
5. Copy a small fixture laptop → basement using the laptop's own SSH. Verify its checksum and inspect the connection endpoints to show data travels directly. Repeat with main as the onward client from the laptop seat.
6. Verify forbidden root paths, unlisted destinations and unsupported protocol clients fail. Verify ordinary SSH still has forwarding off, cleanup leaves no usable signer, and an expired job cannot make a new authentication. Separately document already authenticated sessions that remain open.

Follow [security-key rules](../skills/security-keys/SKILL.md): announce every YubiKey operation, never run one while pkexec may be waiting, and use one plugged-in key for key creation. No new credentials are proposed. Any necessary resident-handle retrieval is a separate announced operation. Never close the owner's existing sessions to force a test; use isolated profiles and sockets. A privileged step requires its own announced password dialog and must finish before key work resumes.

Rollout is opt-in on main and laptop only after these tests pass. Record installed state in the machine notes. Rollback stops the job helpers and removes only feature-specific client settings and installed components through the release installer. Preserve existing SSH sessions, key files, host pins and unrelated configuration.

## Owner decisions before implementation

Proposed prompt reduction: [one PIN entry and one touch per delegated job](ssh-seat-signing-reuse-design.md). That draft changes transport reuse and combines confirmation with PIN entry. It does not change the installed release until reviewed and implemented.

Approve or revise the per-job constrained-agent exception, the configurable lifetime with a ten-minute default, one successful authentication by default, explicit confirmation for every signature, and cancellation on seat lock. Confirm that command text is advisory context; enforcing an exact remote command would require a separate server-side restriction design.

Once approved, arrange the laptop's two outstanding direct login tests with the owner sitting there. Implementation and later deployment are separate steps. This document does not authorize changing live SSH or sshd configuration.
