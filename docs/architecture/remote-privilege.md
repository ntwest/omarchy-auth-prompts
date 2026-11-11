---
kind: architecture
status: active
owner: ntw
created: 2026-11-02
last_verified: 2026-11-07
---

# Remote privilege approval and retained command ownership

Main approves real root commands on Legion and basement through the installed CLI and physical key 0407. All four machines are enrolled as targets, with main, Legion and Asus as approval seats. Ordinary enrolled SSH supports per-command remote approval; main-to-Legion `/usr/bin/true` passed without manual route opening. The [deployment architecture](remote-privilege-deployment.md) records installed versions, successful tests and limits; the [roadmap](../../plans/README.md) records remaining delivery work.

## Agent Index

- Read when: changing direct queued commands, approval ownership, output binding, or checked transport reuse.
- Evidence: source `982306a7b43d096fc28d775c78c94888e4164117` and the [accepted proof](../proof/2026-11-01-direct-queued-software-seat-proof.md).
- Remaining work: [intent map](../context/intent-map.md); [native integration](../plans/2026-10-29-privilege-native-integration.md).
- Boundary: component implementation, guest acceptance, physical acceptance, and deployment are separate results.
- Operating evidence: [installed topology and acceptance](remote-privilege-deployment.md).

## Four-machine approval enrollment

The root enrollment covers `main`, `laptop`, `basement` and `asus`. Main, the Legion laptop and Asus are approval seats. Each can approve a command whose requester and target are any one of the four machines. These are twelve direct routes. They do not add onward execution through a separate requester machine.

The target broker retains the complete route policy. Each approval service proves its own root-owned software broker key, then uses only routes bound to that seat for admission, signing and inbox management. No match or an ambiguous match refuses startup. The signing key is still checked against the selected seat after configuration is built. A password or SSH login alone grants no remote command authority.

Use the existing connection, open, run and close commands below from the approval machine. Replace `laptop` with the remote target's enrolled ID. Authenticate on the selected approval machine with its enrolled hardware key. On the same machine, use ordinary `pkexec-queued` for local root authentication.

Fresh enrollment may join a positive policy generation. A generation above one requires version-three public enrollment with the same generation. Initial activation still requires matching policy, epoch and boot, an absent prior runtime, and the existing no-overwrite checks. It does not release masks belonging to a previous runtime. Restart and reactivation keep that release check.

Create any missing empty polkit source directories before freezing a fresh policy snapshot. Preserve existing directories and their permissions. Otherwise the first namespace setup can create an empty directory in place of a recorded absence and change the source measurement.

The November 6 rollout uses manual enrollment, not a new upgrader or reinstall tool. Main and Legion advanced from generation one to two through the native maintenance operation after verified zero-job retirement. Their broker identities were retained. Completed command outcomes were retained, and historical settled authentication records were archived. The [current state](../context/current-state.md#four-machine-rollout) records installed artifacts and the exact live-test coverage.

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

Privilege transport defaults to 3,600 seconds and permits at most 86,400 seconds. The narrow direct command path creates fresh 120-second approval routes for each invocation. A connection with insufficient remaining lifetime refuses instead of extending its deadline.

`privilege-connection connect`, `status`, and `disconnect` manage this transport. Status can perform a control check without opening a master or authenticating. Disconnect closes only the verified owned connection. It cannot undo an already committed root command.

The [October 29 live record](../_archive/handoff/2026-10-29-085836-reusable-connection-live-verified.md) records two distinct laptop approvals sharing one master, signed and root-confirmed exit 0, route cleanup, and explicit disconnect. That older narrow path does not establish the newer ordinary-SSH product composition.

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

The Python preparation observer runs after independent target-challenge verification and before seat opening. It records the expected request, route, nonce, invocation digest, canonical challenge, and native correlation. It binds output and starts bounded concurrent draining before approval can proceed.

PIRO/PIOS and PIPB/PIPV carry structural messages with zero descriptors. Their codecs preserve canonical shared PREPARE and origin-proof encodings and typed native refusals. Decoding bytes grants no cryptographic authority.

Binding or pump-start failure prevents seat opening and target approval. Completion drains through EOF before request-owned teardown. Output loss or cleanup failure marks output incomplete while preserving any verified signed terminal result and command exit status. It never permits replay.

The general entry adapter validates authoritative classification and scope before output preflight, transport verification, or invocation preparation. It borrows parent routes and creates fresh per-command requests. Signed nonzero exits, signals, confirmed nonexecution, and unknown outcomes remain distinct. The installed CLI has passed bounded main-seat tests against Legion and basement. Broader runtime acceptance remains in the [roadmap](../../plans/README.md).

## Interactive launch and status have component boundaries

The native interactive backend validates policy witnesses, absolute deadlines, and PTY or ordered-pipe descriptors. Python launch, acknowledgement, release, and exit codecs preserve the native identity tuple. A prepared reply is not proof of released execution. Complete ordinary CLI/scoped-shell and terminal/descendant acceptance remain open.

Detached status adapters separate the pinned target relay from the original-requester proof relay. A fixed checked native helper verifies status. The production resolver selects both relays independently from existing checked masters. It takes generation from root-owned v3 enrollment. Failure remains Unknown without command submission, route creation, or implicit authentication. Replacement-process runtime acceptance remains open.

## Inbox registration precedes interactive release

The native Broker retains the exact held frontend and separately verified relay. It captures the relay's kernel identity during PICQ and verifies the seat-root SIC claim before PICV succeeds. Pending PICV queries keep the original socket and deadline. Neither a prepared scope nor a live SSH master permits release without matching registration.

The seat root service supervises fixed controller and relay executables. It checks retained pidfds, executable identities, the enrolled route/key/generation, and the existing SSH master's exact process, socket, configuration, host pin, and selected public key. User connection records locate that master; they do not authorize it. The root-issued SIC uses only purpose `0xbb`.

After release, a separate operation socket from the same frontend carries bounded PIF messages. Each command binds route, scope, inbox nonce, fresh session nonce, request, target nonce, and the canonical signed target PREPARE tuple. Boot, observation, admission, approval, cancellation, and result messages stay distinct. The original requester attaches its actual authentication-turn descriptor. It confirms that descriptor once before approval dispatch. Program output remains on its original two writers.

The ordinary CLI uses root-owned v3 generation and explicit enrolled routes. Open requires genuine controller readiness. Enter borrows an existing route; run and launch use an existing checked SSH master without opening or renewing one. Remote command arguments travel in a bounded hex frame, then undergo local enrollment checks before a fresh scope starts. The wrapper replaces itself with the original-requester runtime after remote classification and never falls back to local authentication.

The [integration plan](../plans/2026-11-02-inbox-cli-integration.md) tracks current gates and fresh guest work. November 4 and November 6 live checks establish bounded installed operation for main-seat/Legion-target and main-seat/basement-target routes with key 0407. Onward and broader lifecycle acceptance remain separate.

Prompt models preserve verified remote command, requester, target, selected key, expiry, and state. Request identifiers and fingerprints have separate diagnostics rows. Local polkit displays only its available context. SSH login presentation remains distinct from root-command approval. The retained ledger records 71 offscreen captures and an independent sampled visual review; complete installed-shell acceptance remains open.

## Authentication and lifecycle records preserve uncertainty

Launcher writes prepared authentication evidence before exposing the challenge. It persists AUTHENTICATING before polkit registration and settles only a confirmed receipt or verified identity refusal. Polling precedes terminal-child cleanup so a failed settlement write can be retried. Native COMMITTED remains durable before child release.

Lifecycle services start with command admission closed. Enabled publication alone cannot open it. The root-peer activation handoff verifies policy, enrollment, current authority-record bytes, boot, and generation before durable acknowledgement. The Broker holds the handoff dispatch lock through its success reply. Native reply-write failure closes admission and recovers without advancing the epoch at that boundary.

Maintenance preserves committed jobs. Active committed jobs block replacement rather than being killed. Reactivation supports later epochs and requires quiescence, verified witnesses, a durable pending transaction, enabled publication, and acknowledged admission. Rollback writes disabled state before removing the installed marker. Boot-guard failure returns to maintenance.

The [October 31 lifecycle record](../_archive/handoff/2026-10-31-203512-activation-prerequisites-integrated.md) records five fresh guests covering activation, sequential duplicate refusal, three artifact-drift refusals, and actual reply EPIPE recovery. No committed job existed in those lifecycle cases. Concurrent handoffs, crash/reboot, successful-reply dispatch ordering, full rollback, and fresh-onboarding ordering remain separate acceptance work.

## Five guests establish the bounded direct proof

All five final guests used source `982306a7b43d096fc28d775c78c94888e4164117` and the production Broker as sole OutcomeStore owner.

| Case | Accepted observation |
| --- | --- |
| `/usr/bin/true` | Exit 0, two retained empty streams, EOF, and settled authentication. |
| Reviewed `/usr/bin/ls` | Exact nonempty stdout and stderr, EOF on both, expected exit 2, and settled authentication. |
| Original owner dies before commit | No child; native cancellation and settled authentication. |
| Frontend dies before commit | No child; native cancellation and settled authentication. |
| Frontend dies after commit | The same root `/usr/bin/sleep 10` child survives observed frontend SIGKILL, exits 0, and settles truthfully. |

The [proof report](../proof/2026-11-01-direct-queued-software-seat-proof.md) owns the A–K decision and exact archive paths. The [manifest](../proof/2026-11-01-direct-queued-attempts.sha256) pins 5,440 files across all 25 retained attempts and three final gate records. Every collector retains `accepted:false`; collection alone is not acceptance.

The committed manifest detects later changes. It cannot detect malicious same-UID host changes made before sealing. Software keys, no-NIC guests, and reviewed guest policy establish no physical-key, real-SSH, onward, crash/reboot, or deployment acceptance. Earlier failed Launcher/component attempts remain failed historical evidence.

## Root upgrades keep admission closed during replacement

Root-upgrade source remains available but is outside the selected manual operating process. It includes a coordinator, native settlement clients, a legacy closure guard, and an isolated bootstrap. The [superseded upgrade plan](../plans/2026-11-02-remote-privilege-root-upgrade.md) retains historical guest evidence. Its unfinished upgrader work is not a delivery prerequisite. Initial enrollment still refuses existing destinations.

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

Activation releases only recorded runtime masks after verified native preparation. The Broker then starts closed and must acknowledge the existing admission handoff. Native acknowledgement takes precedence over a stale Python journal. The matched 13-case root-upgrade matrix exercises these contracts, including genuine old-lifecycle disable followed by upgrade. Its bounded results do not establish paired PAP2, active committed-job conservation, participant-generation mismatch, physical acceptance, or deployment. See the [historical upgrade evidence](../_archive/context/2026-11-06-remote-privilege-state.md).

## Evidence

- Code: [connection manager](../../lib/privilege_connection.py), [original requester](../../lib/privilege_queued_requester_client.py), [frontend preparation](../../lib/privilege_direct_queued_controller.py), [wire codecs](../../lib/privilege_direct_queued_wire.py), and [output observer](../../lib/privilege_prepared_output.py).
- Native ownership: [queued command](../../privilege/native/queued_command.hpp), [Broker](../../privilege/native/broker.cpp), [server](../../privilege/native/broker_server.cpp), [controller](../../privilege/native/target_controller.cpp), and [Launcher](../../privilege/native/launcher.cpp).
- Tests: [wire vectors](../../tests/test_privilege_direct_queued_wire.py), [output ordering](../../tests/test_privilege_prepared_output.py), [entry runtime](../../tests/test_privilege_entry_runtime.py), [server regressions](../../tests/native/privilege/broker_server_test.cpp), and [Launcher regressions](../../tests/native/privilege/launcher_test.cpp).
- Component boundaries: [interactive scope](../../privilege/native/scope.cpp), [launch codecs](../../lib/privilege_scope_launch.py), [status adapters](../../lib/privilege_status_transport.py), [native status verification](../../lib/privilege_status_native.py), and [prompt model](../../ssh-askpass/plugin/PrivilegeModel.js).
- Root upgrade source: [native guard](../../privilege/native/upgrade_guard.cpp), [cold runtime and masks](../../privilege/native/lifecycle_cold_runtime.cpp), [live preparation](../../privilege/packaging/prepare-policy.py), and [preview image builder](../../privilege/packaging/build-policy-image.py). Historical acceptance remains in the [superseded upgrade plan](../plans/2026-11-02-remote-privilege-root-upgrade.md) and [checkpoint archive](../_archive/context/2026-11-06-remote-privilege-state.md).
- Recorded gates: 75 native tests in each final guest; 3,745 Python tests with 171 skips, JavaScript and shell checks, and zero Ruff or basedpyright findings on the frozen source. These are historical gate results, not a new source test run.
- Verified: 2026-11-02 by read-only source review, retained gate-log inspection, handoff pointer validation, and a successful complete SHA-256 manifest check.

## Post-PIN cancellation stays bound through hardware signing

The source root service retains its authenticated reply endpoint in a move-only PIN lease while hardware signing runs. Its signer guard checks controller state, lock state, deadline and cancellation. A valid cancellation is latched, prevents approval from returning, and uses the existing signer path to stop owned helper processes. PIN and reply buffers are wiped on cleanup. This source repair is not yet installed.

After consuming the PIN once, the endpoint accepts only cancellation for the same request and reply key. It retains peer UID and process-start checks. Two pending peer slots, a 250 ms per-peer lifetime and four accepts per check bound its work. The guard checks every retained peer so a silent connection cannot hide a queued cancellation. Undrained queued work or uncertain I/O refuses approval. Verified wrong-bound or malformed frames are discarded.

The [acceptance record](../proof/2026-11-07-ordinary-ssh-cancellation-acceptance.md) separates these source tests from the remaining physical cancellation and missing-popup cases. The code adds no command authority, policy grant or automatic replay.

## Shared authentication presentation

Local Polkit, SSH askpass and remote root approval use the canonical shared card. The [UI architecture](authentication-ui.md) owns titles, keyboard controls, inline Details, color, process attribution and optional agent context. Adapters retain authentication authority. Sharing presentation does not merge the SSH and root protocols.

## Ordinary SSH opens per-command approval scopes

The installed ordinary-SSH launcher supplies a private session hint and reverse control socket for supported enrolled calls. Each hinted `pkexec-queued` request opens a transient approval scope. The normal login shell stays outside it. Explicit checked connection and `privilege-seat open` remain available as separate operating commands.

The [ordinary-SSH architecture](ordinary-ssh.md) records selection, refusal, output and cleanup boundaries. Main-to-Legion root `/usr/bin/true` has a recorded live success without manual route opening. Repeated requests, cancellation and full physical coverage remain in the [roadmap](../../plans/README.md). A successful ordinary SSH login alone never authorizes root.
