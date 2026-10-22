---
kind: spec
status: draft
---

# Approve remote root commands from the owner's current machine

Add a separate, opt-in privilege approval service. A root-owned broker on the execution machine prepares one invocation. The owner approves that invocation with a PIN and touch on the machine where they are sitting. The broker then runs stock `pkexec` as `ntw` and answers only its own process's polkit challenge. Local authentication keeps its existing path.

The owner approved this direction, all four routes, interchangeable keys and a third popup accent. This document is the proposed design for review. No implementation, new credential, service, PAM change or root authorization policy has been installed for this feature. The deployed SSH and popup release remains `7398bbd`.

This extends the [SSH mesh](ssh-mesh-design.md) and [seat-signing design](ssh-seat-signing-design.md). The older [remote-auth research](remote-ssh-auth.md) supplies background and rejected alternatives, not current machine facts or this feature's policy.

## Support both seats and either existing key

The approval seat is main or laptop. Either existing `ssh:ntw` key, 0406 or 0407, can be selected at either seat. Selection uses an enrolled handle and public fingerprint. A key is never permanently assigned to a machine.

| Approval seat | Execution machine | Permitted selected keys |
|---|---|---|
| Laptop | Main | 0406, 0407 |
| Main | Laptop | 0406, 0407 |
| Laptop | Basement | 0406, 0407 |
| Main | Basement | 0406, 0407 |

Basement is an execution target, not an approval seat; it currently has no real display. The requesting account is `ntw`, and the execution account is root. Other accounts and ordinary desktop applications that bypass `pkexec-queued` are outside version 1.

Also support an owned request relayed through main to basement while approval stays on laptop. The signed request distinguishes the requesting machine, execution machine and approval seat. It must not infer the requester from an environment variable or display label.

Basement root SSH remains restricted to main's `100.64.0.10`, including its existing forwarding prohibitions. This feature adds a separately enrolled polkit approval path for the owner-approved routes. It does not change SSH root access, ordinary forwarding defaults or the existing SSH signer's root refusal.

The execution broker, its root policy and the approval seat are trusted. A relay or same-user requester may submit or interfere with requests, but cannot change an approved invocation or sign its approval. The design does not isolate hostile processes sharing the seated account or protect a machine whose root account is compromised. Root on a relay supplies no authorization on another target.

## Offer explicit routing through the existing command wrapper

Opening a finite seat connection opts requests into remote approval. `pkexec-queued` checks for that routing before taking a local hardware turn. Within the opted-in scope it calls the new client; without that scope it follows today's local path. A failed remote request never falls back to a target-screen prompt, password, target YubiKey or terminal PIN.

The proposed interface is:

```text
privilege-seat open --on main --key 0406 --ttl 600s
privilege-seat run --on main --approval-ttl 120s -- /usr/bin/id -u
privilege-seat open --on main --allow basement --key 0407 --ttl 600s
privilege-seat run --on main --to basement -- /usr/bin/id -u
privilege-seat list
privilege-seat close --on main
```

The default execution target is the `--on` machine; `--allow` adds a permitted onward target. `run` uses the selected connection and its bound key. Opening a connection alone does not redirect unrelated processes.

A root-owned launcher gives the selected agent or command tree a private route descriptor. The broker binds the descriptor to kernel peer credentials, the launcher's PID/start identity, an immutable route ID and its deadline. Authorized descendants inherit the descriptor. Before accepting a request, the broker verifies their ancestry and live process identities.

Environment text alone cannot select or inherit authority. The onward broker verifies a signed attachment for that exact route and caller. It does not export a general agent socket or alter SSH configuration.

The native proof must reject sibling processes, copied route names, stale descriptors, PID reuse and requests after disconnect or expiry.

A connection defaults to 600 seconds. A pending invocation defaults to a 120-second approval deadline. Both are configurable, finite and capped by root-owned policy. The effective deadline is the earliest remaining connection, request and policy deadline. Reuse never renews it. Only one approval route can own a given request scope; conflicting opens require explicit replacement.

An expired or disconnected remote scope leaves a refusal record until explicitly closed or replaced. It must not silently become local routing. Closing it restores the ordinary wrapper path for future requests. Already enrolled handles can be selected without device discovery. A missing handle requires a separate announced provisioning operation, never automatic credential creation.

## Keep the authority on the execution machine

Install a root-owned broker and native polkit agent on each execution machine. Their root-owned policy lists permitted requesting UIDs, seat and machine identities, public keys, administrator identities and lifetime limits. Both owner keys are enrolled for all four routes. A writable user file, environment variable or incoming SSH message cannot add authority.

The broker owns the invocation from preparation through authorization. It captures the caller's kernel credentials, retains process identity handles, normalizes the requested invocation and stores an immutable copy. It launches its own child as `ntw` to run `/usr/bin/pkexec --disable-internal-agent`. The caller never supplies a polkit cookie, child PID, arbitrary authenticated identity or an instruction to call `AuthenticationAgentResponse2`.

The native launcher creates an owned, unprivileged parent process and its `pkexec` child from root-controlled code and argument storage. Stock polkit 127 `pkexec` authorizes its parent, using `getppid()`. Register the agent for that parent, not for the `pkexec` PID.

Protect both processes against user-level tracing or memory writes across the credential transition, startup barrier and exec. Do not pass the invocation through a user-controlled helper between approval and `pkexec`.

Both processes run outside a desktop/logind session. Losing the process-specific agent therefore cannot select a desktop agent. The proof must check this behavior on the supported polkit version.

Register a non-fallback agent for that exact parent before releasing the startup barrier. Bind its object path, bus owner, PID/start identity and pidfd, together with the owned `pkexec` child, to one broker job.

Accept callbacks only from polkitd's current system-bus owner. Before responding, match the exact callback cookie, registered subject, action, details, owned process pair and approved invocation. An authentication identity must be offered by polkit and permitted by root-owned enrollment.

The registering agent runs as UID 0. `AuthenticationAgentResponse2` must use its creator UID 0 and the exact matching cookie and allowed identity. Cookies from another agent or job are never interchangeable.

Reject a callback containing `polkit.retains_authorization_after_challenge` before responding, regardless of its value. Reject unsupported retention semantics rather than guessing. The feature must create no temporary authorization that a later unmanaged request could reuse. The native proof must establish that this check covers the supported authority version; it must not revoke unrelated authorizations.

The broker completes at most one authentication conversation for that invocation. Cancellation, a changed process, an unrelated cookie, an unexpected identity, registration failure or loss of polkitd denies it. Remote children must have no desktop-session fallback and no internal terminal agent. The isolated native integration proof below must establish this before production work proceeds.

Polkit supports process-specific agents and a privileged response method tied to an agent UID and cookie. The chosen design uses those interfaces, rather than treating a popup response as root authorization. See the [Authority API](https://polkit.pages.freedesktop.org/polkit/eggdbus-interface-org.freedesktop.PolicyKit1.Authority.html) and [polkit 127 authority source](https://github.com/polkit-org/polkit/blob/9e4894c969eecf26a3ba762f4f7a268aa0fb3e51/src/polkitbackend/polkitbackendinteractiveauthority.c).

## Require approval before starting pkexec

Polkit can return authorization without invoking an agent. The broker must require a fresh hardware approval before launching every managed `pkexec`, including commands already allowed by policy or a temporary authorization. An agent callback alone cannot enforce the one-command rule.

Use this sequence:

1. Prepare the invocation as immutable data. Do not start `pkexec` or target authentication.
2. Establish the enrolled seat, requester and target identities. Issue a broker-signed challenge with a fresh random nonce.
3. On the seat, verify the challenge and complete context before showing a PIN field. Take the seat's existing authentication turn, then obtain one combined PIN/approval submission and one touch.
4. Return the hardware signature. The target verifies the complete request, key and flags, then atomically consumes its nonce. A denied invocation cannot reuse that approval.
5. Release the seat's hardware turn. Obtain the target's existing queue/lock for the short polkit authorization phase, with the approval deadline still enforced.
6. Register the agent for the owned parent and launch its stock `pkexec` child as `ntw`. Answer only a matching, non-retained challenge; an implicit authorization still requires the preceding hardware approval.
7. Release the target authentication lock when the command begins or authorization ends. Preserve the wrapper's current distinction between authentication time and command runtime.

Passing the target lock to the broker must use verified Unix peer credentials and exact descriptor accounting. The caller and broker parent close their copies after acknowledged transfer. The owned `pkexec` child retains the lock until its close-on-exec sweep. A process remaining alive to relay output must not hold an authentication turn for the whole command.

Never hold a target's `pkexec` turn while waiting for a PIN on that same machine as the seat. Remote routing happens before the wrapper acquires its ordinary turn. Simultaneous opposite-direction requests must not deadlock the two hardware queues.

Stock `pkexec` keeps its normal policy decision, PAM session handling and command environment handling. The new root-owned verifier supplies hardware-backed authentication through the privileged agent response instead of PAM password authentication for these managed jobs. This is a new authentication authority requiring explicit enrollment and owner approval. It installs no global allow rule, changes no PAM control field and leaves local authentication and `sudo` untouched. Target queue integration cannot grant authorization. The installed broker's policy limits which administrator identities its hardware enrollment can authenticate.

## Sign the invocation and verify PIN and touch

Give every broker a separate software identity key, stored root-only. Pin its public key alongside the existing SSH host pin during reviewed enrollment. The seat verifies the target broker's signature even when a user-level relay carries the request. SSH encryption alone does not prove that a same-user process is the root broker.

A requester broker attests the actual requesting machine and caller identity. For an onward request, its attestation binds the target nonce, route, caller and invocation digest. The target verifies it against the root-owned, route-specific enrolled requester broker key and role; it never accepts a key supplied by the message. The target incorporates the verified attestation into the final signed challenge before hardware approval. A direct local request uses the target broker's own peer credentials. The approval-seat identity also comes from enrolled local broker identity, not a hostname supplied by the relay.

Use separate signature namespaces for broker challenges, origin attestations, route attachments and hardware approvals. The hardware approval binds the exact broker challenge and verified route. Root software identity keys cannot serve as approval keys.

The signed record includes:

- Protocol version and purpose; a 128-bit request ID and a fresh 256-bit nonce.
- Broker boot identity, root policy generation, route ID and approval deadline.
- Pinned requester, target and seat identities; caller UID/process identity and execution UID.
- Selected hardware public key fingerprint and enrolled administrator identity policy.
- Ordered argument bytes, executable identity, working-directory and environment policy, stdin policy and output recipient.

Use a bounded, fixed-order binary format with length-prefixed fields and golden cross-language test vectors. Reject unsupported versions, missing fields, excess fields, trailing bytes, NUL arguments and oversized input. Encode arbitrary argument bytes without lossy Unicode conversion. Build display text from verified fields; escape controls and render it as plain text.

Implement signing and verification through a separately packaged helper based on the pinned OpenSSH source. The verifier must check the enrolled SK key, application, namespace, complete message and cryptographically verified UP and UV flags. Stock `ssh-keygen -Y verify` success alone is insufficient evidence of both flags: the pinned 10.6p1 `sig_verify` reports signature details but does not enforce this policy. Use verified native signature details, not debug-output parsing or a new Python cryptographic implementation.

The signer opens only the selected handle after queue admission. It requires PIN verification and presence regardless of mutable handle-file options. Reuse the proven one-use PIN handoff and cancellation principles with a distinct privilege context and protocol purpose. Do not make the destination-constrained SSH agent accept arbitrary signatures. Do not forward a general agent, cache a PIN or permit a second signature from one approval.

## State what the command approval binds

The broker executes the recorded argument bytes without inserting a shell. An explicitly requested interpreter remains visible as that interpreter and its arguments. Working-directory and environment policies are shown or identified before approval; arbitrary loader, agent and desktop environment variables are not forwarded.

Version 1 requires an absolute executable whose resolved file and path components are not writable by the requesting user. Hold and validate its file identity through launch; root administrators changing trusted binaries are outside this protection. Reject unsupported invocation forms before PIN entry. User-writable executable snapshots need a separate policy-preserving design and are not silently substituted into a different polkit action.

An invocation approval does not freeze every file, script, network response or standard library the program may read. For example, approving an interpreter with a script path binds the argument, not that script's contents. The command view must not claim to approve those contents. Commands are noninteractive in version 1, with stdin closed; stdin-driven scripts and interactive root shells are refused.

Before authorization is committed, expiry, cancellation, seat lock or disconnect denies the request and stops owned startup processes. No signature or polkit response is accepted after its deadline. After an authorization response has been issued, its command may execute or continue after that deadline. Connection expiry cannot undo a root command, its children or its effects. This is one invocation approval, not a sandbox or revocation of an already issued authorization.

## Share the layout and distinguish the approval type

SSH and remote privilege approvals use the same visual order and spacing. Local privilege retains its existing accent, SSH retains its current accent, and remote privilege gets a third configurable accent, initially amber. Theme overrides must keep text legible and the three types distinguishable. Headings and text carry the distinction without relying on colour.

The remote privilege card presents:

```text
Approve root command on Basement
Runs on Basement · User: ntw → root
Requested through Main

/usr/bin/pacman -Syu

Approve on Laptop · Key 0407
Approval expires: <time>
Request: <full ID, smaller text>
```

The command has its own plain-text, monospace block. It wraps or scrolls without dropping arguments, and the full invocation remains inspectable.

The inspection view numbers each argument separately, including empty arguments. It renders bytes reversibly: printable ASCII remains literal except backslash, which is doubled; every other byte uses a two-digit hexadecimal escape. Never join arguments into an ambiguous shell string. A display-length limit refuses requests that cannot be presented safely.

Test invalid UTF-8, controls, quotes, backslashes and empty arguments in every card state. Fingerprints and technical IDs have a quieter style but remain accessible. Requester, target, account, approval seat, selected key and expiry remain visible in PIN, touch, retry, wait and queue states.

The SSH card uses a distinct SSH heading and the same layout. Its command text remains labelled `Submitted description`, because SSH authentication does not sign the later exec command. The privilege card uses verified invocation fields. Neither path uses `unknown` as an acceptable substitute for missing required context.

Require a new privilege-specific UI capability before signing. An old UI, incomplete context or a missing graphical session denies remote privilege approval. Existing SSH UI capability version 3 remains compatible until its own explicit migration. Previews accept no input and stay visibly marked.

## Bound lifetimes, routing and failure handling

The target enforces expiry with its monotonic clock and boot identity. It signs the remaining lifetime when issuing the challenge.

On receipt, the seat converts that duration into a local monotonic deadline, capped by local policy. It checks that deadline again before opening the key. Transport delay never extends the target's deadline. The target rechecks its own clock before accepting a signature.

Do not compare monotonic readings from different hosts or use wall time as authorization authority. A displayed wall-clock expiry is informational; the target's earlier deadline always wins. Broker restart invalidates pending nonces and routes.

The route key and policy snapshot are immutable. Moving either physical key between seats is supported by closing or replacing the route with that key selected. It does not authorize silent key substitution in an active request. Revocation and changed broker pins or policy generations invalidate pending requests before commitment.

Use bounded queues and per-UID limits. Malformed messages, duplicate responses, failed or cancelled signing, disconnect and expiry get no automatic retry. Cancellation clears the popup, one-use PIN data, native helpers, pending polkit conversation, descriptors and owned runtime files. Preserve unrelated processes, SSH masters and local requests.

Transport uses pinned, unprivileged SSH and explicit private channels. A missing authenticated connection fails or announces a separate cold SSH authentication. Do not hide that authentication inside the one-PIN privilege promise. Reuse of a connection conveys no root permission; every invocation still needs a fresh hardware approval.

The target verifier opens no authenticator. The seat checks the shared queue and pending `pkexec` immediately before hardware use. The broker must not start its target `pkexec` until signing and seat cleanup finish. Lock or uncertain lock status at the seat cancels approval. A securely locked target is not restarted or unlocked to make this work; eligibility of a locked execution target must be explicitly tested and documented.

## Prove the native boundary before building the production path

The first implementation milestone is an isolated native integration proof, not a live PAM experiment. It must demonstrate all of these properties with test identities and an isolated authority:

1. A root-owned agent can register for the owned `ntw` parent that stock `pkexec` authorizes, receive polkitd's challenge and complete only that process pair's allowed identity and cookie. Cross-agent cookies and disallowed identities are rejected.
2. The child has no desktop-session or textual fallback. Agent death before or during a request denies authorization and never reaches target PAM hardware. A private bus alone does not count as a real setuid/polkit integration test.
3. A pre-existing temporary authorization or passwordless action cannot skip the broker's hardware-approval gate. A keep-style action cannot create a later unmanaged authorization through the feature's process or session.
4. Caller real UID, target UID, original arguments, native policy denial, command exit status, stdio and the authentication lock's release point survive the broker-owned launch.
5. Verified signatures with UP only, UV only, neither flag, a software key, a wrong namespace or a modified invocation are refused. Only the enrolled SK key with both required flags can approve.
6. Simultaneous reverse requests, cancellation, expiry, process-ID reuse and broker or seat death leave no pending root authorization or hardware access.

If stock integration cannot meet these conditions, stop and revise this design for owner review. Do not compensate with a passwordless rule, weakened PAM configuration, fake cookie, forwarded agent or broadened root SSH access. The explicitly enrolled hardware verifier is the intended new authentication boundary; weakening an existing authentication path is not a substitute.

Main currently has polkit `127-3`, OpenSSH `10.6p1-2`, and Qt Core/DBus `6.12.0` development interfaces. Other targets need read-only compatibility checks; matching polkit and Qt versions are not assumed. The native service can use the installed Qt DBus interfaces, with a separately pinned OpenSSH-based crypto helper. Runtime Python remains standard-library only.

## Package, enroll and validate without weakening recovery

Stage a reviewed release and native artifacts with source pins and hashes.

User tools install through `install.py`. The broker, public-key policy, identity key and system service use an explicit root installation phase. Root-owned execution paths must not point into a writable checkout or user release directory.

The installer must reject incompatible user, root, UI and native protocol versions.

Enroll each target's broker identity through an already trusted administration channel and review the public pin. Broker identity keys are software keys; this feature creates no new YubiKey credential. If an existing resident handle is missing at a seat, retrieve it only as a separate announced operation under the [security-key rules](../skills/security-keys/SKILL.md).

Retain a working local polkit path and the previous user release. Do not edit `/etc/pam.d/sudo`, root SSH access or existing key registrations.

The systemd unit must account for stock `pkexec`'s setuid transition. Applying `NoNewPrivileges` blindly to that launch path would break it. Use reviewed confinement that preserves the proved native behavior.

Broker and verifier confinement must not silently restrict the approved command's filesystem, network or device access. The launcher therefore needs a separately reviewed execution context. Prove its credential changes, process protection and descriptor transfer in native tests; do not fork a complex threaded runtime and execute arbitrary pre-exec callbacks.

Before deployment, run the project gate, focused native and UI tests, full suite and independent review.

Live installation and any bootstrap `pkexec` are separate supervised phases. Announce their dialogs and complete them before any YubiKey test.

Restart a keepLoaded shell only with no authentication pending and through its normal lock guard.

Acceptance covers all eight seat/key/target combinations in the table. Record correct labels, one combined PIN/approval submission and one touch per warm invocation, root `id -u` output, invocation exit status and a second distinct invocation requiring a new approval. Include laptop approval of main's owned onward request to basement.

Test refusal and cleanup for mismatched keys, broker pins, caller identity, arguments, administrator identity, flags, namespaces, repeated nonces, stale UI, expired routes and failed native registration. Also test Escape, seat lock, disconnect, queue saturation and service crashes. Use software fixtures for wrong-PIN and malformed-provider cases; never spend a real PIN retry intentionally.

Record only request IDs, public fingerprints, program paths, argument digests and outcomes in project audit logs. Never log PINs, raw signatures, cookies or full argument vectors. Stock `pkexec` has its own command auditing, so do not promise that command arguments are absent from system logs. Avoid secret arguments in supervised tests. See the [pkexec 127 source](https://github.com/polkit-org/polkit/blob/9e4894c969eecf26a3ba762f4f7a268aa0fb3e51/src/programs/pkexec.c).

Rollback first cancels pending requests and closes remote routes explicitly. Then stop the broker, unregister its agents, restore the matched previous user release and remove only this feature's service and enrollment files. Do not remove local PAM, polkit policies or ordinary SSH masters. An older wrapper must not be restored while a caller still believes remote routing is active.

## Separate build approval from rollout

The owner has approved the requirements and visual direction. This draft still needs owner review as a written spec. After that approval, write and review the implementation plan, including the isolated native proof and its stop conditions. Product code, root installation and supervised hardware acceptance follow those stages.
