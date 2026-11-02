---
kind: architecture
status: active
owner: ntw
created: 2026-11-02
last_verified: 2026-11-02
---

# Remote privilege approval and retained command ownership

The native Broker can approve and execute an original requester's command while retaining its output and durable outcome. Five isolated software-seat guests establish this bounded path. Inbox and ordinary CLI source integration now exists; its fresh runtime acceptance and complete remote product acceptance remain unfinished.

## Agent Index

- Read when: changing direct queued commands, approval ownership, output binding, or checked transport reuse.
- Evidence: source `982306a7b43d096fc28d775c78c94888e4164117` and the [accepted proof](../proof/2026-11-01-direct-queued-software-seat-proof.md).
- Remaining work: [intent map](../context/intent-map.md); [native integration](../plans/2026-10-29-privilege-native-integration.md).
- Boundary: component implementation, guest acceptance, physical acceptance, and deployment are separate results.

## Checked SSH reuse grants no command authority

The connection manager retains a dedicated ordinary-user SSH master. Reuse checks its enrolled host and broker pins, selected key, boot and process identity, private files, and socket. It never adopts an unrelated master or silently renews an expired connection.

Privilege transport defaults to 3,600 seconds and permits at most 86,400 seconds. The narrow direct command path creates fresh 120-second approval routes for each invocation. A connection with insufficient remaining lifetime refuses instead of extending its deadline.

`privilege-connection connect`, `status`, and `disconnect` manage this transport. Status can perform a control check without opening a master or authenticating. Disconnect closes only the verified owned connection. It cannot undo an already committed root command.

The [October 29 live record](../_archive/handoff/2026-10-29-085836-reusable-connection-live-verified.md) records two distinct laptop approvals sharing one master, signed and root-confirmed exit 0, route cleanup, and explicit disconnect. That older narrow path does not establish the newer ordinary-SSH product composition.

## The original requester keeps command output

The root Broker owns policy, Launcher state, and the OutcomeStore. The original requester remains in its checked interactive scope and retains two distinct output writers. A separate checked frontend runs outside that scope. It cannot replace the original owner.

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

The general entry adapter validates authoritative classification and scope before output preflight, transport verification, or invocation preparation. It borrows parent routes and creates fresh per-command requests. Signed nonzero exits, signals, confirmed nonexecution, and unknown outcomes remain distinct. The production CLI now composes these boundaries; fresh runtime acceptance remains open.

## Interactive launch and status have component boundaries

The native interactive backend validates policy witnesses, absolute deadlines, and PTY or ordered-pipe descriptors. Python launch, acknowledgement, release, and exit codecs preserve the native identity tuple. A prepared reply is not proof of released execution. Complete ordinary CLI/scoped-shell and terminal/descendant acceptance remain open.

Detached status adapters separate the pinned target relay from the original-requester proof relay. A fixed checked native helper verifies status. The production resolver selects both relays independently from existing checked masters and takes generation from root-owned v3 enrollment. Failure remains Unknown without command submission, route creation, or implicit authentication. Replacement-process runtime acceptance remains open.

## Inbox registration precedes interactive release

The native Broker retains the exact held frontend and separately verified relay. It captures the relay's kernel identity during PICQ and verifies the seat-root SIC claim before PICV succeeds. Pending PICV queries keep the original socket and deadline. Neither a prepared scope nor a live SSH master permits release without matching registration.

The seat root service supervises fixed controller and relay executables. It checks retained pidfds, executable identities, the enrolled route/key/generation, and the existing SSH master's exact process, socket, configuration, host pin, and selected public key. User connection records locate that master; they do not authorize it. The root-issued SIC uses only purpose `0xbb`.

After release, a separate operation socket from the same frontend carries bounded PIF messages. Each command binds route, scope, inbox nonce, fresh session nonce, request, target nonce, and the canonical signed target PREPARE tuple. Boot, observation, admission, approval, cancellation, and result messages stay distinct. The original requester attaches its actual authentication-turn descriptor and confirms it once before approval dispatch. Program output remains on its original two writers.

The ordinary CLI uses root-owned v3 generation and explicit enrolled routes. Open requires genuine controller readiness. Enter borrows an existing route; run and launch use an existing checked SSH master without opening or renewing one. Remote command arguments travel in a bounded hex frame, then undergo local enrollment checks before a fresh scope starts. The wrapper replaces itself with the original-requester runtime after remote classification and never falls back to local authentication.

The [integration plan](../plans/2026-11-02-inbox-cli-integration.md) tracks current gates and fresh guest work. These source paths do not establish installed UI, physical-key, onward, or full lifecycle acceptance.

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

The [proof report](../proof/2026-11-01-direct-queued-software-seat-proof.md) owns the A–K decision and exact archive paths. The [manifest](../proof/2026-11-01-direct-queued-attempts.sha256) pins 5,440 files across all 25 retained attempts plus three final gate records. Every collector retains `accepted:false`; collection alone is not acceptance.

The committed manifest detects later changes. It cannot detect malicious same-UID host changes made before sealing. Software keys, no-NIC guests, and reviewed guest policy establish no physical-key, real-SSH, onward, crash/reboot, or deployment acceptance. Earlier failed Launcher/component attempts remain failed historical evidence.

## Evidence

- Code: [connection manager](../../lib/privilege_connection.py), [original requester](../../lib/privilege_queued_requester_client.py), [frontend preparation](../../lib/privilege_direct_queued_controller.py), [wire codecs](../../lib/privilege_direct_queued_wire.py), and [output observer](../../lib/privilege_prepared_output.py).
- Native ownership: [queued command](../../privilege/native/queued_command.hpp), [Broker](../../privilege/native/broker.cpp), [server](../../privilege/native/broker_server.cpp), [controller](../../privilege/native/target_controller.cpp), and [Launcher](../../privilege/native/launcher.cpp).
- Tests: [wire vectors](../../tests/test_privilege_direct_queued_wire.py), [output ordering](../../tests/test_privilege_prepared_output.py), [entry runtime](../../tests/test_privilege_entry_runtime.py), [server regressions](../../tests/native/privilege/broker_server_test.cpp), and [Launcher regressions](../../tests/native/privilege/launcher_test.cpp).
- Component boundaries: [interactive scope](../../privilege/native/scope.cpp), [launch codecs](../../lib/privilege_scope_launch.py), [status adapters](../../lib/privilege_status_transport.py), [native status verification](../../lib/privilege_status_native.py), and [prompt model](../../ssh-askpass/plugin/PrivilegeModel.js).
- Recorded gates: 75 native tests in each final guest; 3,745 Python tests with 171 skips, JavaScript and shell checks, and zero Ruff or basedpyright findings on the frozen source. These are historical gate results, not a new source test run.
- Verified: 2026-11-02 by read-only source review, retained gate-log inspection, handoff pointer validation, and a successful complete SHA-256 manifest check.
