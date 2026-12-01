---
kind: architecture
status: retired
owner: ntw
created: 2026-11-02
last_verified: 2026-11-16
---

# Remote privilege approval and retained command ownership

> **Retired 2026-12-01.** This describes the privilege broker, seat signer or patched OpenSSH, whose source was removed in commit 9955e36. Links into `lib/`, `bin/`, `privilege/` and `ssh/seat-agent/` point at files that no longer exist; read them at commit 5b8b864. Current state: [the retirement plan](../../../plans/2026-11-29-legacy-privilege-retirement.md).

A root command on one enrolled machine can be approved with a hardware key on another. All four machines are enrolled as targets, and main, Legion and Asus are approval seats. Main approves real root commands on Legion and basement with physical key 0407, both through the `privilege-seat` CLI and from an ordinary SSH session that reuses its existing connection. The [deployment architecture](remote-privilege-deployment.md) records installed versions, successful tests and limits. The [roadmap](../../../../plans/README.md) records remaining delivery work.

The broker command and the ordinary SSH handoff are drawn in [the handoff pictures](../../../diagrams/README.md).

## Agent Index

- Read when: changing direct queued commands, approval ownership, output binding, inbox registration, lifecycle operations, checked transport reuse, or the begin-to-probe age.
- Evidence: the source and tests named under each section, and the [bounded guest proof](../../../proof/2026-11-01-direct-queued-software-seat-proof.md).
- Remaining work: [roadmap](../../../../plans/README.md) and [intent map](../../../context/intent-map.md).
- Boundary: component implementation, guest acceptance, physical acceptance, and deployment are separate results.
- Operating evidence: [installed topology and acceptance](remote-privilege-deployment.md).

## Four-machine approval enrollment

The root enrollment covers `main`, `laptop`, `basement` and `asus`. Main, the Legion laptop and Asus are approval seats. Each can approve a command whose requester and target are any one of the four machines. These are twelve direct routes. They do not add onward execution through a separate requester machine.

The target broker retains the complete route policy. Each approval service proves its own root-owned software broker key, then uses only routes bound to that seat for admission, signing and inbox management. No match or an ambiguous match refuses startup. The signing key is still checked against the selected seat after configuration is built. A password or SSH login alone grants no remote command authority.

Use the existing connection, open, run and close commands below from the approval machine. Replace `laptop` with the remote target's enrolled ID. Authenticate on the selected approval machine with its enrolled hardware key. On the same machine, use ordinary `pkexec-queued` for local root authentication.

Fresh enrollment may join a positive policy generation. A generation above one requires version-three public enrollment with the same generation. Initial activation still requires matching policy, epoch and boot, an absent prior runtime, and the existing no-overwrite checks. It does not release masks belonging to a previous runtime. Restart and reactivation keep that release check.

Create any missing empty polkit source directories before freezing a fresh policy snapshot. Preserve existing directories and their permissions. Otherwise the first namespace setup can create an empty directory in place of a recorded absence and change the source measurement.

Enrollment and root installation are manual, supervised operations. There is no upgrader or reinstall tool on the normal path. Each machine keeps its own policy generation; a seat and a target need not share one. The [deployment architecture](remote-privilege-deployment.md) records each machine's generation and how it got there.

## Stock polkit runs against a measured policy image

Polkitd, its libraries and `/usr/bin/pkexec` stay stock. No blanket allow rule is installed. The target broker starts stock `pkexec` as `ntw` and answers only its own process's polkit challenge.

Remote approval needs a reviewed policy profile whose supported requests cannot retain authorization. The image builder packs the reviewed polkit sources into a SquashFS image, and the native policy-image check compares the image's fs-verity SHA-256 digest with the enrolled value. A policy source that changes after review causes drift. Remote approval then stays unavailable until a reviewed image is prepared and activated through the lifecycle helper.

Each target maps only reviewed executables to polkit actions. A program outside those mappings is not supported for remote approval. For example, basement's six reviewed mappings exclude `/usr/bin/env`.

## The seat signs the complete invocation

Every broker has its own root-only software identity key. Its public key is pinned in enrollment next to the SSH host pin. A seat verifies the target broker's signature even when a user-level relay carries the request, so SSH encryption alone never proves a peer is the root broker.

The approval signature covers the full invocation. The fixed crypto helper accepts approval signatures only from a security key with application `ssh:ntw`, and only when both the user-presence and user-verification flags are set. It refuses a security key for a broker signature. Each signature purpose has its own SSHSIG namespace, so a signature for one purpose cannot be replayed as another.

The OutcomeStore keeps terminal command records for at most 30 days.

## A begin stays open for five seconds

The approval seat limits how old a pending begin may be when the target probe arrives. The limit is five seconds. It covers only that gap.

It is not the five-second PIN handoff in seat signing. It is not the five-second `ssh -O check` bound in ordinary SSH.

The seat drops a begin that has not been admitted once the clock is at or after the begin receipt plus five seconds.

When the seat checks the target's probe, it expires the admission if that receipt is five seconds or more after the begin receipt.

Both checks read `maximum_begin_to_probe_age`.

The target does not apply this cutoff.

Tests on a fake clock admit a begin at 2,300 ms and at 4,999 ms. They refuse one at 5,000 ms and at 5,001 ms.

Source commit `5344538` sets this limit.

Main's root seat has used it since 2026-11-16.

That install came from source `7838fd7`.

Main's user release remains `1343a9f`.

Legion, basement and Asus were not updated. Their last recorded root and user release is `1343a9f`, which uses two seconds.

Three recorded main-to-Asus checks hit the two-second seat and ended unknown, exit 69, before a card opened.

A fourth check on 2026-11-16 passed this five-second admission, opened a card, and was cancelled one second later. It also ended unknown, exit 69.

None was replayed.

The [current state](../../../context/current-state.md) keeps the timings, including the 22:47 UTC retry at 2,267 ms and request `6c426880fd84b3eecc7873e818f3b773`.

## Protocol v4 lets the seat choose among the route's keys

Protocol v4 lets the approval seat pick which enrolled key signs, so the requester no longer has to guess which key is plugged in. The source has two ways to issue v4. A route can enable `seat_key_choice`, or the target can select touch approval. With PIN approval and key choice off, v2 uses one `selected_key` that must match exactly. See the [approval verification design](../specs/2026-11-18-approval-verification-design.md) for the touch mode proof and the [deployment record](remote-privilege-deployment.md) for installed state.

**The v4 challenge carries a list.** From v4 onward the challenge holds `allowed_keys`, a sorted list of one to eight keys of one to 512 bytes each, and `hint_key`, which must be a member. The seat's card shows the whole list. `key_set_fingerprint` hashes the list into one `SHA256:` fingerprint of 50 bytes that the card and context records use in place of a single key ([Python](../../lib/privilege_protocol_v2.py), [native](../../privilege/native/protocol.hpp)). The helper purposes are `challenge-v4` (8) and `approval-v4` (9), so a v4 signature cannot be replayed as v2.

**The approval record names the key that signed.** The hardware-signed approval record is `PAP` version 0x04 and carries `used_key`. The target's signed result, `StatusOutcome`, has no key field, so status replies do not name the key. Tests check the signed record instead (the [spec](../../../specs/2026-11-14-vendor-neutral-key-identification-design.md) records this deviation). The root seat log reports `used=<label> tries=<n>` at stage 21 ([controller](../../privilege/native/root_seat_admission_controller.cpp)).

**The route flag controls key choice.** The route policy field `seat_key_choice` defaults to false and uses a strict parser. In PIN mode, flagged routes issue v4. In touch mode with the flag off, the target issues v4 with all enrolled route keys and the seat tries touch credentials first. Before signing, the target checks that the challenge it holds matches the lease's key choice ([`onward_challenge_matches_key_choice`](../../privilege/native/broker.cpp)). It accepts a receipt when the signing key is any listed key and the current policy still allows it, rather than by equality with one key. The seat checks the list against its own route policy: the sorted route set, or one member of it, with the hint listed.

**An explicit key can only narrow the lease.** `OMARCHY_PRIVILEGE_SSH_KEY` sets the lease key scope, `route_set` or `selected_only` ([`LeaseKeyScope`](../../privilege/native/broker.hpp)). In PIN mode, `selected_only` makes `allowed_keys` just the chosen key. Touch mode still lists all enrolled route keys. The override narrows and never widens. An unknown label refuses, and the launcher exits 2 ([ssh client](../../lib/privilege_ssh_client.py)).

**The seat tries each listed handle on the one plugged key.** The seat tries the hint first, then the other handles in list order, through the existing OpenSSH signing path. A sysfs-only FIDO census counts the plugged FIDO devices and is repeated between tries ([census](../../privilege/native/seat_fido_census.hpp)). The seat tries the other handles only when the census finds exactly one device. One PIN serves every try and is wiped once when signing ends, on every exit path. The [spec](../../../specs/2026-11-14-vendor-neutral-key-identification-design.md) says to wipe after each try. Phase 1 holds the PIN in root memory up to the approval deadline instead, so a wrong guess costs a touch but no second PIN entry. A census that cannot be taken, or that changes between tries, ends signing at stage 22.

**The card has no key label.** The card record `PUC` 0x02 and the context record `PVCR` 0x02 carry no single label. They carry a count and the list. The [UI architecture](../../../architecture/authentication-ui.md#v4-cards-show-no-single-key-label) describes the card texts.

### Known limits of v4

- A FIDO key with no USB ancestor in sysfs, such as one over Bluetooth or uhid, blocks v4 approvals. v2 still works with it.
- A key that exposes two FIDO nodes counts as two devices. Only the hint is tried.
- OpenSSH's catch-all signing error (stage 7, -4) also covers a missed touch. A wrong first guess or a missed touch therefore costs one extra touch prompt.
- The card cannot change its text during a request. "Touch again to try key N" is deferred to phase 2.
- Turning the flag off refuses pending v4 requests instead of finishing them.
- Unprivileged tests do not cover the end-to-end v4 commit and refusal paths. They need root lab cases or physical cases before any route is flagged.
- Nothing is installed, and `seat_key_choice` is off on every host.

## Manual operation on main and the laptop

Normal operation reuses enrollment and the reviewed policy. It needs no upgrade or reinstall tool. The example below uses main as the approval seat and the laptop as requester and target. Each root command requires its own physical-key approval at its selected seat.

Start the checked connection on main if it is disconnected. Open a route whose lifetime fits inside the connection's remaining lifetime, run commands, then close the route:

```sh
privilege-connection connect --on laptop --key 0407 --ttl 1h
privilege-seat open --on laptop --key 0407 --ttl 300s
privilege-seat run --on laptop -- /usr/bin/id -u
privilege-seat close --on laptop
```

Connection status is available through `privilege-connection status --on laptop --key 0407 --json`. `privilege-seat list` shows route and inbox state. A completed command may leave the route open with its scope-bound inbox closed. The next `run` starts a controller for its new scope, using the same route and checked connection.

For a service restart, close the route first. Run the following locally on each participant, then explicitly reopen the route on main. The root request opens that machine's password dialog.

```sh
pkexec-queued /usr/libexec/omarchy-privilege/lifecycle.py restart
```

Restart preserves enrollment, identities, the policy image, and policy epoch. Its root-only broker operation checks committed jobs before changing mode or closing scopes. A busy restart returns a positive count and changes nothing. When idle, the broker first closes admission to prevent a new commit. The existing quiesce and activation sequence then replaces the runtime at the same epoch.

If a request reports an unknown result, retain its diagnostic and inspect that exact request. Never resubmit it automatically. For administrative recovery, the fixed helper also supports `disable`; policy replacement remains a separate operation.

Target operations use fresh verified one-shot sockets. The notification socket opens after target preparation and turn confirmation. Scope cleanup removes the old origin lease and preserves uncertain outcomes; cancellation before authentication settles only from an actual NotStarted result.

## Checked SSH reuse grants no command authority

The connection manager retains a dedicated ordinary-user SSH master. Reuse checks its enrolled host and broker pins, selected key, boot and process identity, private files, and socket. It never adopts an unrelated master or silently renews an expired connection.

Privilege transport defaults to 3,600 seconds and permits at most 86,400 seconds. A per-command transport, including one borrowed from an ordinary SSH connection, permits at most 600 seconds. The narrow direct command path creates fresh 120-second approval routes for each invocation. A connection with insufficient remaining lifetime refuses instead of extending its deadline.

`privilege-connection connect`, `status`, and `disconnect` manage this transport. Status can perform a control check without opening a master or authenticating. Disconnect closes only the verified owned connection. It cannot undo an already committed root command.

The [October 29 live record](../../handoff/2026-10-29-085836-reusable-connection-live-verified.md) is the first evidence that two approvals can share one master. That narrow path does not establish the later ordinary-SSH composition.

## The original requester keeps command output

The root Broker owns policy, Launcher state, and the OutcomeStore. The original requester remains in its checked interactive scope. It retains two distinct output writers. A separate checked frontend runs outside that scope. It cannot replace the original owner.

The requester submits through PIRQ/PIRA and reads receipt-bound PIRW/PIRX status. The frontend uses PIRN/PIRD, PRAQ PREFLIGHT, PIRO/PIOS, verified target PREPARE, and PIPB/PIPV. Request, route, ticket, invocation, and target bindings must agree throughout the exchange.

Fresh operation sockets from the same frontend process do not create a new role. Its unique registered parked connection must remain live. Closing that connection revokes its role witness, even when duplicated descriptors remain open. Re-registering creates a new witness generation and cannot revive an old capability.

The direct capability separates precommit authority from result visibility. Precommit requires the live frontend and original owner, exact role and tuple, current policy and key state, and valid deadlines. The current exact frontend role may read its result after the precommit deadline. Historical native outcome publication does not depend on frontend survival or an in-memory queue entry.

## Preparation retains an exact cancellation owner

The server reserves a direct preparation slot before claiming native PREPARE. It retains the exact native job before later binding, signing, or controller construction can fail. The table has 16 slots and respects a lower configured pending limit.

Failed cancellation or store queries retain the job's retry owner. They return refusal or Unknown rather than claiming nonexecution. Native outcome publication compares the actual Launcher result with the associated OutcomeStore record. It remains monotonic and idempotent; commitment never becomes NotStarted.

Before commitment, the controller and Launcher check both frontend and original-owner liveness. Launcher repeats that check after synchronous polkit registration. After commitment, frontend loss cannot stop polling, erase the job, or substitute a result.

Direct-command cleanup closes request-owned resources. It preserves the borrowed interactive scope, shell, parent, and route. The separate scoped-relay controller keeps its existing ownership and revocation rules.

## Output attaches before approval

Read from the frontend to the broker. The frontend binds the output before approval. The broker retains the command and the launcher runs it after approval.

[![Components that admit, approve, run, and report one broker command](../../../diagrams/remote-privilege/component-broker.svg)](../diagrams/remote-privilege/component-broker.svg)

[![PNG of the broker components](../../../diagrams/remote-privilege/component-broker.png)](../diagrams/remote-privilege/component-broker.png)

Follow the output attachment before the approval exchange, then the launch and result. If the result is unknown, the requester leaves the command unreplayed.

[![Broker command sequence from preparation to terminal outcome](../../../diagrams/remote-privilege/sequence-broker-command.svg)](../diagrams/remote-privilege/sequence-broker-command.svg)

[![PNG of that broker command](../../../diagrams/remote-privilege/sequence-broker-command.png)](../diagrams/remote-privilege/sequence-broker-command.png)

The Python preparation observer runs after independent target-challenge verification and before seat opening. It records the expected request, route, nonce, invocation digest, canonical challenge, and native correlation. It binds output and starts bounded concurrent draining before approval can proceed.

PIRO/PIOS and PIPB/PIPV carry structural messages with zero descriptors. Their codecs preserve canonical shared PREPARE and origin-proof encodings and typed native refusals. Decoding bytes grants no cryptographic authority.

Binding or pump-start failure prevents seat opening and target approval. Completion drains through EOF before request-owned teardown. Output loss or cleanup failure marks output incomplete while preserving any verified signed terminal result and command exit status. It never permits replay.

## Exit status maps only from signed results

The client reports a command's exit status only from a verified terminal result. An exit code passes through unchanged. A signal becomes `128 + signal` only at the CLI process boundary. Confirmed nonexecution, `NOT_STARTED`, returns 69. A known exit or signal survives output loss: the command status is kept with a diagnostic, output is marked incomplete, and the client returns 74. With no terminal result, the installed CLI also returns 74, with the diagnostic that the outcome is unknown and must not be resubmitted. Interrupting the CLI returns 130. Nothing is retried, status is not queried automatically, and local authentication is never tried as a fallback.

The installed `privilege-seat run` path uses the original-requester queued runtime described under inbox registration. A separate general entry adapter, `PrivilegeEntryRuntime`, ships in the user release and is component-tested, but the CLI does not dispatch through it. It applies the same mapping and raises an unknown-outcome error instead of returning 74 when no terminal result exists. It checks classification, borrowed scope freshness and output capability before transport verification or invocation preparation. It never opens, renews or closes the borrowed parent routes, and each command gets a fresh request and approval.

## Interactive launch and status have component boundaries

The native interactive backend validates policy witnesses, absolute deadlines, and PTY or ordered-pipe descriptors. Python launch, acknowledgement, release, and exit codecs preserve the native identity tuple. A prepared reply is not proof of released execution. Complete ordinary CLI/scoped-shell and terminal/descendant acceptance remain open.

Interactive launch puts the command tree in a fresh root-owned cgroup. Classification uses the kernel peer record and the observed cgroup inode, so a sibling holding copied descriptors, environment values or route bytes stays outside the scope. Expiry, a different broker instance, or an uncertain classification makes scoped descendants refuse; they never fall back to local authentication. Only an explicit close returns a process to local routing.

Detached status adapters separate the pinned target relay from the original-requester proof relay. A fixed checked native helper verifies status. The production resolver selects both relays independently from existing checked masters. It takes generation from root-owned v3 enrollment. Failure remains Unknown without command submission, route creation, or implicit authentication. Replacement-process runtime acceptance remains open.

## Inbox registration precedes interactive release

The native Broker retains the exact held frontend and separately verified relay. It captures the relay's kernel identity during PICQ and verifies the seat-root SIC claim before PICV succeeds. Pending PICV queries keep the original socket and deadline. Neither a prepared scope nor a live SSH master permits release without matching registration.

Registration is asynchronous. While the same challenge is pending, PICV returns a typed unavailable reply. The frontend polls every 25 milliseconds inside the original held deadline, with at most `ceil(remaining_seconds / 0.025) + 1` attempts. Expiry, any other refusal, a malformed reply, a changed binding or a disconnect closes the held session. It never repeats PILS, PICH, PICQ, PICS, command submission or approval.

The seat root service supervises fixed controller and relay executables. It checks retained pidfds, executable identities, the enrolled route/key/generation, and the existing SSH master's exact process, socket, configuration, host pin, and selected public key. User connection records locate that master; they do not authorize it. The root-issued SIC uses only purpose `0xbb`.

After release, a separate operation socket from the same frontend carries bounded PIF messages. Each command binds route, scope, inbox nonce, fresh session nonce, request, target nonce, and the canonical signed target PREPARE tuple. Boot, observation, admission, approval, cancellation, and result messages stay distinct. Program output remains on its original two writers.

PIF messages use their own persistent notification socket, never the PILS interactive control socket, so asynchronous frames cannot race terminal queries. Each destination holds at most one pending frame. A full buffer, EAGAIN, EOF or role loss revokes the session and keeps committed native outcomes. Before a seat opens a card, the relay sends a PIFA admission probe; the frontend answers only with the target's signed admission result for the same request and seat nonce. No synthetic admission success exists.

The original requester owns its authentication turn. It polls a read-only PIRT query every 25 milliseconds until native state reports the command prepared. It then takes the turn lock, attaches the turn once, and sends one PITA confirmation for the same request, ticket and route. Native accepts PITA only from that original owner and only after the turn is attached. The frontend waits for the turn-confirmed phase before it deposits the seat approval. A lost or uncertain turn exchange ends the request as Unknown and is never repeated.

The ordinary CLI uses root-owned v3 generation and explicit enrolled routes. Open requires genuine controller readiness. Enter borrows an existing route; run and launch use an existing checked SSH master without opening or renewing one. Remote command arguments travel in a bounded hex frame, then undergo local enrollment checks before a fresh scope starts. The wrapper replaces itself with the original-requester runtime after remote classification and never falls back to local authentication.

Installed live checks cover the main-seat routes to Legion and basement with key 0407; the [deployment architecture](remote-privilege-deployment.md#acceptance-and-its-limits) lists them. Onward execution and broader lifecycle acceptance remain separate.

## Authentication and lifecycle records preserve uncertainty

Launcher writes prepared authentication evidence before exposing the challenge. It persists AUTHENTICATING before polkit registration and settles only a confirmed receipt or verified identity refusal. Polling precedes terminal-child cleanup so a failed settlement write can be retried. Native COMMITTED remains durable before child release.

Lifecycle services start with command admission closed. Enabled publication alone cannot open it. The root-peer activation handoff verifies policy, enrollment, current authority-record bytes, boot, and generation before durable acknowledgement. The Broker holds the handoff dispatch lock through its success reply. Native reply-write failure closes admission and recovers without advancing the epoch at that boundary.

Maintenance preserves committed jobs. Active committed jobs block replacement rather than being killed. Reactivation supports later epochs and requires quiescence, verified witnesses, a durable pending transaction, enabled publication, and acknowledged admission. Rollback writes disabled state before removing the installed marker. Boot-guard failure returns to maintenance.

The fixed lifecycle helper accepts only `reactivate`, `restart`, `boot-guard`, `maintenance`, `disable`, `rollback` and `recover-to-disabled`. The boot unit runs `boot-guard`, not an unconditional disable.

Recovery does not depend on a running broker. A systemd-activated recovery socket accepts one fixed five-byte request. The recovery service first proves from root-owned enrollment, procfs and persisted scope records that its kernel peer is outside every managed scope. Only then does it ask stock polkit for the non-retained `org.omarchy.privilege.recover` action, which requires administrator authentication. On success it runs only the fixed `recover-to-disabled` operation.

The [October 31 lifecycle record](../../handoff/2026-10-31-203512-activation-prerequisites-integrated.md) is the bounded guest evidence for activation, duplicate refusal, artifact drift and reply-failure recovery. Concurrent handoffs, crash/reboot, successful-reply dispatch ordering, full rollback, and fresh-onboarding ordering have no acceptance result yet.

## Five guests establish the bounded direct proof

Five isolated guests on one frozen source proved the Broker-owned direct path with software keys. They covered a successful command, retained nonempty output with a nonzero exit, original-owner and frontend loss before commit, and frontend loss after commit with the root child surviving. The [proof report](../../../proof/2026-11-01-direct-queued-software-seat-proof.md) and its [manifest](../../../proof/2026-11-01-direct-queued-attempts.sha256) own the source hash, cases and archive paths.

That proof used software keys, no-NIC guests and reviewed guest policy. It establishes no physical-key, real-SSH, onward, crash/reboot or deployment acceptance.

## Root upgrades keep admission closed during replacement

Root-upgrade source remains in the tree but is outside the manual operating process the owner chose on 2026-11-04. It includes a coordinator, native settlement clients, a legacy closure guard, and an isolated bootstrap. The [decision log](../../../context/decisions.md) records why the upgrader left the delivery path; its unfinished work is not a delivery prerequisite. Initial enrollment still refuses existing destinations. The contracts below describe that retained source.

Plan preparation reads the old runtime before using target policy. It preserves the existing administrator enrollment and derives a missing inbox configuration only from existing routes. The operator pins a shared target generation above both machines’ authenticated counters. Each local jump must stay within 16 advances. The target user release is pinned separately from the active release.

Policy preview copies the fixed policy sources and adds the candidate recovery mapping in private staging. It leaves live policy unchanged and produces pending review evidence. The image builder can inspect that reviewed preview without treating it as active policy. Native offline inspection returns a separate type that cannot enter activation or admission. Activation still measures live policy and requires the real prepared-authority witness.

The bootstrap binds the reviewed candidate and installer digests in root-owned authorization records before executing its root-owned installer copy. The staged coordinator executes a separately hashed native guard through its verified file descriptor. Upgrade records use fixed paths and content-addressed native receipts and evidence.

Native settlement preserves the original OutcomeStore lock and terminal records. A positive committed count blocks replacement. Legacy PMNT closure is separate from authentication settlement. Original process handles and the outcome lock remain held until native closure evidence is published. Native maintenance advances the counter without restoring an older fence. An interrupted transition without reproducible kernel proof remains closed.

The Python coordinator holds one upgrade lock across plans. Its append-only journal records backup, installation, restoration, removal, and fence regeneration. Recovery accepts only verified old or candidate bytes and metadata. Before restoring runtime artifacts, rollback validates all backups and live destinations. It preserves the administrator enrollment and regenerates fence-bound policy at the current generation. Policy images retain their fs-verity inode through verified hard links.

Replacement proof retains the original mount-namespace descriptor and process handle until verification completes. Later advances verify the prior retirement receipt and freshly pin the current authority. A stale Broker listener is removed only after the original processes and cgroups are dead and the held OutcomeStore audit proves zero committed jobs. Its exact inode must still match and refuse connections.

Reactivation can rebuild policy at the current epoch after native code independently proves a cold modern runtime and owned masks. The transition releases parent locks before the child acquires its authentication lock. It removes the old authority setup before unmounting and rebuilding the image. Ordinary preparation cannot perform that teardown.

A historical mask transition binds the plan, nonce, boot, target generation, old and target policy, completed receipt and evidence, ownership records, and exact mask inodes. Its producer verifies completed closure and advances before target publication. Cached receipt recovery accepts each installed policy artifact only when it matches the independently verified original or target version. The later consumer requires complete target publication and retains all current cold-runtime and zero-job checks.

Modern retirement need not have a prior COLD transition. If the fixed pointer is absent, native code requires closed old-runtime reconciliation, the complete advance chain, strict current mask ownership, and modern cold-runtime proof. A present malformed or incorrect pointer refuses. Ordinary reactivation likewise uses strict current-policy proof only when the historical pointer is absent.

Disabled old runtime has a separate authority case. When no owned authority record exists, native code strictly pins the stock authority instead of assuming a historical prepared namespace. The verified CLOSE receipt binds the old policy generation, which may lag the disabled runtime counter. These checks preserve monotonic counter advancement without relaxing enabled-runtime proof.

One opaque ownership-directory lock stays held across cached repair, pointer selection, proof, ledger retirement, receipt publication, and transition publication. The publisher reuses that retained lock without reacquiring it. Mask release uses the same lock through exact verified-transition comparison, journal publication, mask removal, pointer removal, and fsync. This prevents publication from replacing the selected transition during release.

Mask release first validates that transition and fsyncs a fixed release journal. Retries accept the attested masks and records, records left after removal, or verified absence. A mask without its ownership record refuses. The transition disappears only after durable mask and record removal; bounded orphan-journal cleanup requires verified empty state.

Native executable verification has a dedicated 64 MiB bound. Reports retain their 4 MiB limit. Live and preview policy preparation execute the retained no-follow, hash-verified descriptor, preserving the selected inode through execution.

Activation releases only recorded runtime masks after verified native preparation. The Broker then starts closed and must acknowledge the existing admission handoff. Native acknowledgement takes precedence over a stale Python journal. The matched 13-case root-upgrade matrix exercises these contracts, including genuine old-lifecycle disable followed by upgrade. Its bounded results do not establish paired PAP2, active committed-job conservation, participant-generation mismatch, physical acceptance, or deployment. The [checkpoint archive](../../context/2026-11-06-remote-privilege-state.md) holds that evidence.

## Post-PIN cancellation stays bound through hardware signing

The source root service retains its authenticated reply endpoint in a move-only PIN lease while hardware signing runs. Its signer guard checks controller state, lock state, deadline and cancellation. A valid cancellation is latched, prevents approval from returning, and uses the existing signer path to stop owned helper processes. PIN and reply buffers are wiped on cleanup. This repair has been installed since 2026-11-07.

After consuming the PIN once, the endpoint accepts only cancellation for the same request and reply key. It retains peer UID and process-start checks. Two pending peer slots, a 250 ms per-peer lifetime and four accepts per check bound its work. The guard checks every retained peer so a silent connection cannot hide a queued cancellation. Undrained queued work or uncertain I/O refuses approval. Verified wrong-bound or malformed frames are discarded.

The [acceptance record](../../../proof/2026-11-07-ordinary-ssh-cancellation-acceptance.md) separates these source tests from the remaining physical cancellation and missing-popup cases. The code adds no command authority, policy grant or automatic replay.

## Shared authentication presentation

Local Polkit, SSH askpass and remote root approval use the canonical shared card. The [UI architecture](../../../architecture/authentication-ui.md) owns titles, keyboard controls, inline Details, color, process attribution and optional agent context. Adapters retain authentication authority. Sharing presentation does not merge the SSH and root protocols.

## Ordinary SSH opens per-command approval scopes

The installed ordinary-SSH launcher supplies a private session hint and reverse control socket for supported enrolled calls. Each hinted `pkexec-queued` request opens a transient approval scope. The normal login shell stays outside it. Explicit checked connection and `privilege-seat open` remain available as separate operating commands.

A supported login reuses the configured login identity and the persistent SSH connection. Each login adds its own approval forwarding, and a root request borrows that connection without another SSH authentication. Root enrollment, command approval and signed outcomes still govern execution.

The [ordinary-SSH architecture](ordinary-ssh.md) records selection, refusal, output and cleanup boundaries. Live results are in the [deployment architecture](remote-privilege-deployment.md#acceptance-and-its-limits). Approval from Legion or Asus, both keys, and the wider failure matrix remain in the [roadmap](../../../../plans/README.md). A successful ordinary SSH login alone never authorizes root.

## Evidence

- Code: [connection manager](../../lib/privilege_connection.py), [original requester](../../lib/privilege_queued_requester_client.py), [queued runtime](../../lib/privilege_queued_runtime.py), [requester wire](../../lib/privilege_queued_requester_wire.py), [CLI runtime](../../lib/privilege_cli_runtime.py), [frontend preparation](../../lib/privilege_direct_queued_controller.py), [wire codecs](../../lib/privilege_direct_queued_wire.py), [output observer](../../lib/privilege_prepared_output.py), [entry adapter](../../lib/privilege_entry_runtime.py), and [inbox registration polling](../../lib/privilege_scope_client.py).
- Native ownership: [queued command](../../privilege/native/queued_command.hpp), [Broker](../../privilege/native/broker.cpp), [server](../../privilege/native/broker_server.cpp), [controller](../../privilege/native/target_controller.cpp), [Launcher](../../privilege/native/launcher.cpp), [inbox master checks](../../privilege/native/seat_inbox_master_backend.cpp), [outcome retention](../../privilege/native/outcomes.cpp), and [policy image](../../privilege/native/policy_image.cpp).
- Signing and policy: [fixed crypto helper](../../privilege/crypto/approval-helper.c), where approval purposes require application `ssh:ntw` with user presence and verification; [policy preparer](../../privilege/packaging/prepare-policy.py); and [image builder](../../privilege/packaging/build-policy-image.py).
- Lifecycle and recovery: [lifecycle helper](../../privilege/packaging/lifecycle.py), [recovery admission](../../privilege/native/recovery_admission.hpp), [recovery socket](../../privilege/packaging/omarchy-privilege-recovery.socket), and [recovery polkit action](../../privilege/packaging/org.omarchy.privilege.recovery.policy).
- Component boundaries: [interactive scope](../../privilege/native/scope.cpp), [launch codecs](../../lib/privilege_scope_launch.py), [status runtime](../../lib/privilege_status_runtime.py), [status adapters](../../lib/privilege_status_transport.py), and [native status verification](../../lib/privilege_status_native.py).
- Root upgrade source: [coordinator](../../privilege/packaging/upgrade.py), [native guard](../../privilege/native/upgrade_guard.cpp), [cold runtime and masks](../../privilege/native/lifecycle_cold_runtime.cpp), and [preview image builder](../../privilege/packaging/build-policy-image.py).
- Tests: [wire vectors](../../tests/test_privilege_direct_queued_wire.py), [output ordering](../../tests/test_privilege_prepared_output.py), [entry runtime](../../tests/test_privilege_entry_runtime.py) including `test_signed_signal_maps_only_at_process_boundary`, `test_signed_not_started_is_confirmed_nonexecution` and `test_lost_result_after_commitment_never_retries_or_falls_back`, [status runtime](../../tests/test_privilege_status_runtime.py), [lifecycle executor](../../tests/test_privilege_lifecycle_executor.py), [recovery admission](../../tests/native/privilege/recovery_admission_test.cpp), [interactive scope](../../tests/native/privilege/scope_test.cpp) including `interactive_stdio_rejects_wrong_shape_and_unsafe_descriptors`, [server regressions](../../tests/native/privilege/broker_server_test.cpp), and [Launcher regressions](../../tests/native/privilege/launcher_test.cpp).
- v4 key choice: [protocol vectors](../../privilege/protocol-v4.json), [native seat signer](../../privilege/native/seat_hardware_signer.cpp) and [lease key scope](../../privilege/native/broker.hpp). Source and unit tests only; no installation or physical test.
- Begin-to-probe age: [shared constant](../../privilege/native/seat_popup_request_verifier.hpp) `maximum_begin_to_probe_age`. The approval seat prunes an unadmitted begin in [root_seat_admission_controller.cpp](../../privilege/native/root_seat_admission_controller.cpp) and expires admission in `AuthenticatedTargetExchange::admit` ([seat_popup_request_verifier.cpp](../../privilege/native/seat_popup_request_verifier.cpp)). The target does not apply this cutoff. Tests: [seat admission](../../tests/native/privilege/root_seat_admission_controller_test.cpp) `test_five_second_begin_window` (2,300 ms and 4,999 ms admitted; 5,000 ms and 5,001 ms refused) and [verifier](../../tests/native/privilege/seat_popup_request_verifier_test.cpp) ("TAP at the five-second deadline is refused"). Source commit `5344538`. Installed on main's root seat on 2026-11-16. The installer compared the loaded broker and seat with the capsule. Legion, basement and Asus were not updated. Verified 2026-11-16 by source inspection and that installer log.
- Verified 2026-11-14 by source inspection. No test, installation or authentication ran for that update. The begin-to-probe bullet above is the 2026-11-16 addition.

