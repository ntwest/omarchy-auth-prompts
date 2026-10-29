---
kind: plan
status: draft
last_verified: 2026-10-29
---

# Privilege Native Integration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Connect the reviewed interactive scope backend to the root broker, then deliver a bounded, kernel-bound command and output path without releasing a process or a root command on an unverified Python claim.

**Architecture:** The native broker remains the authority boundary. It creates an interactive child behind B's release gate, records the authenticated parent scope, retains each original command submitter, and creates a server-owned controller-role record for the exact ordinary-user F proxy that opened the verified broker socket. Production F orchestration runs as the selected seat user (currently UID 1000), not as operating-system root. F encodes bounded packets and transports bytes, but native code rechecks every identity, policy, descriptor, deadline, and output attachment before it releases either gate.

**Tech Stack:** C++23, Linux `SOCK_SEQPACKET`, `SCM_RIGHTS`, `SO_PASSCRED`, pidfds, cgroup v2, existing root policy/authority/outcome stores, CMake/CTest, and the disposable `privilege/lab` VM.

**Spec:** [Remote approval design](../../plans/remote-privilege-approval-design.md), [parallel delivery plan](2026-10-29-remote-privilege-parallel-delivery.md), [entry runtime plan](2026-10-29-privilege-entry-runtime.md), and [interactive scope plan](2026-10-29-privilege-interactive-scope.md).

This is the controller-review checkpoint. It defines native work only. It does not authorize product code, a service start, installation, SSH, hardware authentication, or a live root command.

## Global Constraints

- Preserve B's move-only `RootValidatedInteractiveLaunch`, `PendingInteractiveScopeLaunch`, policy witness checks, root-created cgroup, original absolute deadline, and pidfd-only release/cancellation rules.
- `BrokerStatusServer` must install `RootInteractivePolicyWitness` with a fresh snapshot source. Each snapshot independently verifies the active authority instance and captures its profile plus active authority/profile epoch, then independently loads the verified `RootPolicy` and captures its `policy_generation`. It returns all three values only after both checks succeed. The fields remain distinct, but existing production guards require their values to agree with the authority and route generation. Preserve that equality; each later comparison also checks the corresponding field against its fresh source. Missing, unreadable, mismatched, or stale state refuses.
- A normal command borrows an existing interactive parent. It never opens, renews, replaces, closes, or recreates that parent per command.
- The kernel-captured original requester, not a controller relay, supplies requester identity. Environment variables, route strings, copied FDs, output correlation values, and Python objects grant no authority.
- Version-one root command stdin stays closed. Root command stdout and stderr use a separate native attachment; approval frames and target-exchange frames never carry program bytes.
- Keep the stock pkexec executable identity and environment policy. Do not add target-side PAM fallback or infer an exit code from pidfd readability.
- No command is replayed. A pre-commit failure records `NOT_STARTED` only when native proof establishes nonexecution. A post-commit loss retains `COMMITTED`, `EXITED`, or `SIGNALED` as applicable.
- Do not log PINs, raw signatures, cookies, full argv, or output. Audit only IDs, pins, program path/argument digests, and outcome tags.
- The legacy fixed scoped relay remains a separate regression path. It does not become a shell, command inbox, or output transport.
- New and changed C++ follows `privilege/native/cpp-conventions.toml`: `./gate.sh format`, `./gate.sh lint`, and `./gate.sh test`. The implementation also runs changed-line suppression checks from the declared base.

## Review Focus

- A process outside the registered cgroup, including a sibling with copied descriptors or route bytes, must not submit, read output, or become remotely classified.
- Success without exactly one pidfd, a matching ACK nonce, or a live matching client pidfd must leave the interactive gate closed.
- Two commands from one interactive parent must receive separate request IDs, approval state, output attachments, and terminal records without closing the parent.
- A stale profile, epoch, policy generation, broker instance, route deadline, or controller registration must refuse before either release gate opens.
- Large simultaneous stdout and stderr must drain before approval completion can wait for terminal status; input is EOF from the start.
- A transport/output failure after commitment must not erase a verified `EXITED` or `SIGNALED` result, and it must not cause a retry or local fallback.

## Current Gaps That This Plan Closes

`scope.cpp` already implements the pending interactive child and rejects an absent policy witness. It is not reachable: `Broker` has no interactive factory, `BrokerStatusServer` has no policy-witness installer, and `broker_wire` has no interactive packet family.

The current `Broker::launch_scoped_relay_internal` accepts only two relay descriptors, permits one scope on a lease, and then releases a fixed relay. That model cannot serve an interactive parent plus later commands. The replacement keeps one registered parent scope and stores command-specific records beneath it.

`Launcher::run_pkexec_child` redirects stdin to `/dev/null` but lets stdout and stderr inherit the broker context. `TargetExchangeSshChannel` uses SSH standard streams for framed control. Neither is an authenticated output plane, so neither may be reused.

## File Boundaries

| Path | Responsibility |
| --- | --- |
| `privilege/native/interactive_launch_wire.hpp/.cpp` | Bounded `PILS`, `PILA`, `PILK`, `PILR`, and `PILQ`/`PILX` phase-one launch, confirmed-release, and exit-query codecs only. |
| `privilege/native/interactive_exit.hpp/.cpp` | Native-parent-owned pidfd duplicate and one-shot `waitid(P_PIDFD, ...)` exit-record store. |
| `privilege/native/interactive_command_wire.hpp/.cpp` | Later bounded command submission, controller claim, terminal-query, and output-attach control packets. No program bytes. |
| `privilege/native/command_output.hpp/.cpp` | Move-only native output attachment, bounded nonblocking drain state, and exact native binding checks. |
| `privilege/native/broker.hpp/.cpp` | Interactive parent registration, immutable queued-command ownership, one-use controller claims, and durable close/recovery transitions. |
| `privilege/native/broker_wire.hpp/.cpp` | Dispatch the new local packet families without changing PRPC or the legacy PRLR/PRLA grammar. |
| `privilege/native/broker_server.hpp/.cpp` | Root-only policy-witness installation, controller-endpoint registration, ACK processing, and ordered native handoffs. |
| `privilege/native/launcher.hpp/.cpp` | Create and bind stdout/stderr pipes before commitment; preserve closed stdin and outcome semantics. |
| `privilege/native/broker_executor.hpp/.cpp` | Bounded drain supervision and cancellation/recovery state for attached output. |
| `privilege/native/target_exchange_wire.hpp/.cpp` | Add only control records needed to bind/query an output attachment. Never add stdout/stderr payload frames. |
| `privilege/native/CMakeLists.txt`, `privilege/native/gate.sh` | Add named libraries, test targets, format/lint inventory, and no live runner. |
| `tests/native/privilege/*` | Pure codecs, broker/server/launcher/output unit and integration fixtures. |
| `privilege/lab/interactive_scope_suite.cpp` | Disposable-VM cgroup, PTY, descriptor, signal, output, and recovery proof. |
| `privilege/lab/run.sh`, `privilege/lab/guest-run.sh` | Register a named isolated guest target only after the suite is linkable. |

`scope.hpp/.cpp` and `scope_test.cpp` remain B-owned. This plan consumes their released API. If F needs a scope correction, it asks the controller to route it to B rather than editing those files concurrently.

## Native Interface Contract

The following declarations are the required native boundary. Exact private record layouts may stay in `.cpp` files, but these ownership and consumption rules must remain visible in the headers.

```cpp
// broker.hpp
struct InteractiveCommandRequest final {
    RouteId route_id;
    Argv argv;
};

class QueuedInteractiveCommand final;       // move-only; not wire-constructible
class RegisteredSeatController final;          // server-owned role for one ordinary F proxy
class NativeCommandOutputAttachment final;  // move-only; holds native pipe ends

[[nodiscard]] auto Broker::launch_interactive_internal(
    KernelPeer& peer, const RouteId& route_id,
    const InteractiveLaunchRequest& request)
    -> Result<PendingInteractiveScopeLaunch>;
[[nodiscard]] auto Broker::enqueue_interactive_command_internal(
    KernelPeer& peer, const InteractiveCommandRequest& request)
    -> Result<QueuedInteractiveCommand>;
[[nodiscard]] auto Broker::claim_interactive_command_internal(
    RegisteredSeatController& controller, const RequestId& request_id)
    -> Result<QueuedInteractiveCommand>;
[[nodiscard]] auto Broker::bind_output_attachment_internal(
    RegisteredSeatController& controller, const RequestId& request_id)
    -> Result<NativeCommandOutputAttachment>;
[[nodiscard]] auto Broker::query_interactive_terminal_internal(
    RegisteredSeatController& controller, const RequestId& request_id)
    -> Result<ExecutionResult>;
[[nodiscard]] auto Broker::query_interactive_exit_internal(
    KernelPeer& peer, const RouteId& route_id, const RequestId& scope_id)
    -> Result<InteractiveExitRecord>;

// broker_server.hpp
struct VerifiedInteractiveProfileEpochSnapshot final {
    ProfileId profile;
    std::uint64_t profile_epoch;
};

[[nodiscard]] auto BrokerStatusServer::load_verified_interactive_profile_epoch_snapshot()
    -> Result<VerifiedInteractiveProfileEpochSnapshot>;
[[nodiscard]] auto BrokerStatusServer::install_interactive_policy_witness(
    std::shared_ptr<const InteractivePolicySnapshotSource> source) -> Result<void>;
[[nodiscard]] auto BrokerStatusServer::bind_interactive_controller_role_internal(
    KernelPeer& peer, const RouteId& route_id, const RequestId& scope_id) -> Result<void>;
```

`launch_interactive_internal` accepts only a `KernelPeer` captured from the local `SOCK_SEQPACKET` client, an explicit decoded `RouteId`, and the decoded bounded request. `RouteId` is a lookup key, not authority. Native code matches it to the live root lease, allowed key set, selected seat, and the captured peer before creating B's otherwise private launch context. `InteractiveLaunchRequest` intentionally contains only topology, argv, cwd, and environment. The method consumes the received descriptors and copies the lease's original deadline, broker instance, profile epoch, and policy generation. It rejects a second interactive parent for the same route. It leaves the existing `launch()` and PRLR path unchanged.

`load_verified_interactive_profile_epoch_snapshot` is the root-owned source for the active profile and profile epoch. It verifies the active authority instance. It returns that instance's profile and an independently captured profile epoch. A caller cannot supply either field. `RootInteractivePolicySnapshotSource::snapshot()` calls that API. It separately loads the verified `RootPolicy` for `policy_generation`. It constructs B's snapshot from those two results. It reads each field from its named source and preserves the existing generation-equality checks. Production requires profile epoch, authority-record generation, `AuthorityInstance::policy_generation`, `RootPolicy::policy_generation`, and route generation to agree. A parser may retain different field values, but a production fixture with epoch `17` and policy generation `41` must refuse. Fixtures independently change each source and prove refusal before release.

`enqueue_interactive_command_internal` first classifies the captured peer. It requires the sole active registered interactive parent for the same route, a live pidfd, matching cgroup inode, and the original unexpired deadline. It generates the nonzero 16-byte request ID itself, saves the immutable `Argv`, original `ProcessIdentity`, cgroup identity, duplicated original pidfd, scope ID, route, deadline, profile epoch, policy generation, and invocation digest. The saved original caller is later used for POR, requester status, output recipient, and outcome ownership.

At root broker bootstrap, `BrokerStatusServer::create_with_routes` installs the role registrar on the existing verified production broker endpoint. The ordinary F proxy opens that endpoint through the already exported `open_verified_broker_socket(BrokerSocketEndpoint.production())`. It retains the same connection for the phase-one multi-packet/FD exchange. When its `PILS` has passed route and peer checks, the server creates one server-owned `RegisteredSeatController` record. The record has role `interactive-controller`, the route's root-selected seat, and the exact kernel-observed UID/PID/start identity plus a duplicated peer pidfd. It sends no role FD and no later CLI can acquire or inherit one. `PILK` can activate that record only on the same verified connection from the same live peer. `PILQ` checks that same saved PID/start/pidfd identity on every packet. A copied socket or pidfd, same-UID sibling, UID-zero connection, caller-chosen ticket, or Python correlation value fails the kernel-peer comparison. This requires per-message credentials/pidfd evidence, not only the file descriptor of a connected socket.

`claim_interactive_command_internal` consumes one queued record. It returns an opaque record with the original requester proof inputs and immutable invocation, never a caller-provided identity. Failed claim, expiry, broker restart, controller loss, or policy drift produces refusal and closes any held start barrier.

`bind_output_attachment_internal` may run only after a one-use claim and before `seat.open()`. It revalidates the queued record and creates pipe ends retained by native code. The child receives only stdout and stderr write ends; stdin remains `/dev/null`. The attachment binds request ID, route ID, invocation digest, target nonce, challenge digest, saved original UID/PID/start/cgroup/pidfd, exact output recipient, helper role/identity, broker instance, profile epoch, deadline, and each descriptor role/device/inode. It does not make those Python-visible values authoritative.

## Local Wire Contract for F Python

All packet parsers reject truncated packets, control truncation, unknown tags, trailing bytes, wrong descriptor counts, zero IDs/nonces, over-limit fields, and any received credential/cgroup/process field. Packets use the existing big-endian `Writer`/`Reader` style. Every local packet is at most 65,536 bytes.

### Phase-one interactive launch, release, and exit query

| Frame | Direction | Exact payload and descriptors |
| --- | --- | --- |
| `PILS\x01` | F proxy → native broker | route ID (16), topology (`pty=0`, `pipes=1`), argv count (u8), each argv as u16 length plus bytes, cwd u16 length plus bytes, env count (u8), each env as u16 length plus bytes. PTY transfers exactly one fresh slave FD. Pipes transfer exactly three distinct FDs in stdin, stdout, stderr order. |
| `PILA\x01` success | native broker → F proxy | tag `0`, route ID (16), scope ID (16), ACK nonce (32), UID (u32, exactly 1000), launcher PID (u32), launcher start identity (u64), remaining lifetime (u64 nanoseconds), then exactly one pidfd through `SCM_RIGHTS`. |
| `PILA\x01` refusal | native broker → F proxy | tag `1`, typed `Error` byte, and zero descriptors. |
| `PILK\x01` | F proxy → native broker | scope ID (16), route ID (16), ACK nonce (32), launcher PID (u32), launcher start identity (u64); zero descriptors. It is an acknowledgement request, not evidence that the child was released. |
| `PILR\x01` success | native broker → F proxy | tag `0`, route ID (16), scope ID (16), ACK nonce (32), launcher PID (u32), launcher start identity (u64); zero descriptors. It is sent only after `PendingInteractiveScopeLaunch::release()` returns success. |
| `PILR\x01` refusal | native broker → F proxy | tag `1`, typed `Error` byte, and zero descriptors. It is sent when a valid `PILK` reaches a native refusal, including a release-gate policy/instance/identity failure. |
| `PILQ\x01` | F proxy → native broker | route ID (16), scope ID (16); zero descriptors. The server requires the exact saved `RegisteredSeatController` PID/start identity and its live duplicated pidfd, not a generic UID or route-owner check. |
| `PILX\x01` success | native broker → F proxy | tag `0`, route ID (16), scope ID (16), launcher PID (u32), launcher start identity (u64), then exit tag: `0=running`, `1=exited` plus u8 exit code, `2=signaled` plus u8 signal, or `3=unknown` with no code. Zero descriptors. |
| `PILX\x01` refusal | native broker → F proxy | tag `1`, typed `Error` byte, and zero descriptors. |

Bounds are 64 argv entries, 4,096 bytes per argv item, 16,384 bytes total argv, a 4,096-byte absolute normalized cwd, 32 environment entries, 4,096 bytes per environment item, and 16,384 bytes total environment. The accepted environment names and values are exactly B's allowlist. The broker expands an empty argv request into the root-owned `ntw` account shell and fills the required allowlisted environment before it calls B; B itself never receives an empty argv or environment. Every explicit command is a policy-approved absolute unprivileged argv.

`PILA` success means **prepared and still held**. F must not proxy an interactive session or report release from `PILA` or `PILK`. It does so only after the matching successful `PILR`. After sending `PILA` plus the sole pidfd, the server reads `PILK` on the same accepted verified client connection. It verifies the saved `KernelPeer` remains live and identical. It mints `RootInteractiveLaunchAcknowledgement` only after those checks. It then calls `PendingInteractiveScopeLaunch::release()`. It sends successful `PILR` only afterward. If `release()` refuses after an otherwise valid ACK, native sends `PILR` refusal. It cancels and closes the held scope, and never reports it as released. If delivery of a successful `PILR` itself fails, native does not manufacture a refusal after release. The F proxy treats state as unknown. Native retains the active scope and exit record. Later native result/recovery rules decide its terminal state. Any failure before a successful release calls `cancel()` and sends no later success.

F must allocate the PTY pair, retain the master, copy approved terminal settings to the slave, relay bytes, apply resize with `TIOCSWINSZ`, and route terminal signals only through the verified process group. It never passes the existing SSHD terminal or a PTY master to the child. In pipe mode it proxies EOF and `SIGPIPE` behavior but does not grant a controlling terminal. F polls `PILQ`; it waits for the native-authenticated `PILX` record and never infers an exit code from pidfd readability.

The broker is the one and only reaper for an interactive launcher. Before calling `release()`, it duplicates B's delivered launcher pidfd into its private `InteractiveExitStore`. The store is keyed by route, scope, and the saved launcher PID/start identity. B's scope registry retains its own held pidfd/cgroup entry after `PendingInteractiveScopeLaunch` consumes its release gate. The pending object may destroy its delivery duplicate. That does not remove either retained record. Once release succeeds, no `PendingInteractiveScopeLaunch` path calls `waitpid` for this child. `InteractiveExitStore` alone first observes readiness. It then calls `waitid(P_PIDFD, held_pidfd, &siginfo, WEXITED | WNOHANG)` exactly once. It converts `CLD_EXITED` to the u8 exit code and `CLD_KILLED`/`CLD_DUMPED` to the u8 signal. It stores the immutable result. It returns `unknown` only for an unclassifiable native result. Readiness alone remains `running` until that `waitid` result exists. The store retains the terminal record until the broker's normal durable cleanup. `PILQ` reads that record and never performs another wait.

The first deliverable freezes the six frame families above in source vectors. Use these fixed test identities for its one PTY canonical case: route ID `000102030405060708090a0b0c0d0e0f`, scope ID `101112131415161718191a1b1c1d1e1f`, ACK nonce `202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f`, PID `1001`, start identity `2`, and remaining lifetime `120000000000` nanoseconds. The vector supplies a fresh PTY-slave descriptor out of band. The implementation test emits the complete byte arrays for `PILS`, `PILA`, `PILK`, both `PILR` tags, `PILQ`, and each `PILX` tag from those values; F consumes those arrays rather than reconstructing a second grammar. One composition test injects a failure in B's post-ACK release check and proves that it returns `PILR` refusal, closes the held child, and produces no execution.

### Command inbox, output attach, and terminal query

| Frame | Direction | Exact payload and descriptor rule |
| --- | --- | --- |
| `PIRQ\x01` | scoped wrapper → native broker | route ID (16), argv count (u8), argv entries as the launch format; zero descriptors. The broker ignores any caller-supplied request ID. |
| `PIRN\x01` | native broker → registered seat-controller role | request ID (16), route ID (16), scope ID (16), invocation digest (32), original deadline as u64 remaining nanoseconds. It is a notification, not authority. |
| `PIRC\x01` | registered seat-controller role → native broker | request ID (16), route ID (16), controller sequence (u64); zero descriptors. It consumes one queued ticket and returns no process/cgroup authority over the wire. |
| `PIOA\x01` | registered seat-controller role → native broker | request ID (16), route ID (16), invocation digest (32), target nonce (32), challenge digest (32), controller sequence (u64); zero descriptors. It binds a native output relay and returns no output descriptor to the approval controller. |
| `PIOT\x01` | registered seat-controller role → native broker | request ID (16), route ID (16); zero descriptors. The response is a typed durable `ExecutionResult`, never output bytes or a synthetic exit code. |

`PIRC` and `PIOA` are delivered only by the registered seat-controller role; they are not accepted on an arbitrary broker connection or the target SSH control channel. `PIRN` may reveal only correlation fields to the controller. It does not reveal argv, credentials, pidfds, cgroup identifiers, or output descriptors.

The separately registered output-relay role starts nonblocking, bounded stdout/stderr drains immediately after successful `PIOA` and before it calls `seat.open()`. It treats a short sink write or stream error as output incomplete. Its later `ExecutionOutputPump.close() -> None` closes output only. It never cancels a command, closes borrowed parents, or changes a native outcome. The wrapper owns unknown-outcome cleanup. The seat controller still asks `PIOT` for the signed terminal result. The terminal record does not claim to sign output bytes, lengths, or digests.

### Draft cross-host output-relay contract

Task 4 does not reuse the approval/control connection for output and does not send local output FDs to the seat controller. `PIOA` creates two server-owned native roles instead: a target `TargetOutputRelayRole`, bound to the attachment's two pipe read ends, and an originating-machine `RequesterOutputReceiverRole`, bound to the saved original requester machine, UID, PID/start identity, and duplicated pidfd. The receiver's recipient is the immutable `Invocation.output_recipient` captured with the original request, cross-checked to the saved original requester; it is never a controller-selected seat. The role exists even if controller seat and requester are different machines, and it follows the same path when they happen to be equal.

The two roles establish a new authenticated output-only transport, separate from the target-exchange SSH control stream and from every `PIL*`, `PIR*`, `PIOA`, and `PIOT` packet. Its setup record is `PORQ\x01` from the exact saved requester receiver to the target role: request ID (16), route ID (16), invocation digest (32), target nonce (32), challenge digest (32), and a fresh receiver nonce (32). The target verifies all fields against the attachment and verifies the authenticated transport peer is the saved requester machine. It replies `PORA\x01` success with tag `0`, the same request/route IDs, and a fresh target relay nonce (32), or refusal with tag `1` and typed `Error`; both have zero descriptors. The requester receiver verifies the response values before accepting either data stream. No PID, UID, seat, recipient, or output target is caller-selected in either record.

After `PORA` success, the transport carries exactly two unidirectional raw byte streams, target-to-requester, in fixed stdout then stderr order. Those stream bytes have no control framing and cannot be parsed as approval or target-exchange messages. The target role is the sole holder of the read ends; the receiver role is the sole local delivery point to the saved original requester process. Both sides close their local stream copies on loss. Loss records output incomplete and leaves the native command outcome unchanged. Task 4 must specify the existing pinned remote-peer authentication that authenticates this new transport before implementation; it must not add a generic SSH connection or a controller-owned output path.

### Python-facing adapter requirements

F owns the Python codec and its integration. The adapter must provide these operations, with byte fields held exactly as encoded above:

```python
launch_interactive_scope(route_id: bytes, topology: Literal[0, 1], argv: tuple[bytes, ...],
                         cwd: bytes, environment: tuple[bytes, ...], fds: tuple[int, ...])
    -> InteractiveLaunchReply
acknowledge_interactive_scope(reply: InteractiveLaunchReply) -> InteractiveReleaseReply
submit_interactive_command(route_id: bytes, argv: tuple[bytes, ...]) -> bytes
claim_interactive_command(request_id: bytes, route_id: bytes) -> ClaimedCommand
attach_command_output(claim: ClaimedCommand, invocation_digest: bytes,
                      target_nonce: bytes, challenge_digest: bytes) -> tuple[int, int]
query_interactive_terminal(request_id: bytes, route_id: bytes) -> SignedTargetExecutionResult
query_interactive_exit(route_id: bytes, scope_request_id: bytes) -> InteractiveExitRecord
```

`InteractiveLaunchReply` exposes correlation values and one pidfd only. `acknowledge_interactive_scope` sends `PILK` and waits for a matching `PILR`; it returns only after a success `PILR`, raises a typed refusal for `PILR` tag `1`, and treats disconnect after `PILK` as unknown rather than released. `query_interactive_exit` sends `PILQ` and decodes only the matching `PILX`: tag `0` with `running`, `exited(code)`, or `signaled(signal)` returns that exact `InteractiveExitRecord`; tag `0` with `unknown` returns `InteractiveExitRecord.unknown`, which is not evidence of a result and does not authorize retry or local fallback; tag `1` raises its typed native refusal. A socket loss before a complete `PILX` is transport-unknown, not an inferred exit state. `ClaimedCommand` is controller-local correlation data, not a proof. The adapter never compares target-local monotonic time with its own clock; native code alone interprets the saved absolute deadline. It feeds `ExpectedExecutionBinding` from its independently captured pre-approval control state and accepts a terminal result only when request ID, route ID, target nonce, and challenge digest all match.

## Phased Work

### Task 1: Freeze phase-one prepared/ACK/confirmed-release and exit vectors

**Files:** Create `privilege/native/interactive_launch_wire.hpp`, `privilege/native/interactive_launch_wire.cpp`, and `tests/native/privilege/interactive_launch_wire_test.cpp`. Modify `privilege/native/CMakeLists.txt` and `privilege/native/gate.sh`.

**Interfaces:** Produces the `PILS`/`PILA`/`PILK`/`PILR`/`PILQ`/`PILX` structures and encode/decode functions above. Consumes only `types.hpp`, `scope.hpp`, and the existing bounded Reader/Writer conventions. It does not create a command inbox, role endpoint, output attachment, or child process.

- [ ] **Step 1: Write failing canonical-vector tests.** Cover the fixed PTY vector above, one pipes launch, exact descriptor order/count, ACK, both `PILR` tags, each `PILX` state, typed refusal, and every maximum boundary.
- [ ] **Step 2: Run the new codec target.** Expected: compile or test failure because the codec and target do not exist.
- [ ] **Step 3: Implement the pure codecs.** Reject all negative vectors: zero IDs/nonces, unapproved topology, nonabsolute or overlong cwd, excess argv/environment totals, duplicate/trailing data, truncated control, unexpected descriptors, and every unknown tag.
- [ ] **Step 4: Publish immutable byte vectors.** Give F the source byte arrays, state tags, and descriptor-count table now, before the broker composition exists. The contract marks `PILA` as prepared, `PILK` as request-only, and success `PILR` as the only release confirmation. F may implement its Python codec and PTY proxy against them.
- [ ] **Step 5: Run the focused codec test.** Expected: PASS without a broker, root, cgroup, SSH, or hardware.

### Task 2: Compose and release the interactive parent

**Files:** Create `privilege/native/interactive_exit.hpp`, `privilege/native/interactive_exit.cpp`, and `tests/native/privilege/interactive_exit_test.cpp`. Modify `privilege/native/CMakeLists.txt`, `privilege/native/gate.sh`, `privilege/native/broker.hpp`, `privilege/native/broker.cpp`, `privilege/native/broker_server.hpp`, `privilege/native/broker_server.cpp`, `privilege/native/broker_wire.hpp`, `privilege/native/broker_wire.cpp`, `tests/native/privilege/broker_test.cpp`, `tests/native/privilege/broker_server_test.cpp`, and `tests/native/privilege/broker_wire_test.cpp`.

**Interfaces:** Consumes B's `InteractivePolicySnapshotSource`, `RootInteractivePolicyWitness`, `RootValidatedInteractiveLaunch`, and `PendingInteractiveScopeLaunch`; Task 1's launch codec. Produces `install_interactive_policy_witness`, `launch_interactive_internal(peer, route_id, request)`, the server-owned ordinary-user controller-role binding, and the native-parent-owned `query_interactive_exit_internal` record.

- [ ] **Step 1: Write failing broker/server tests.** Assert that no installed witness, a source error, authority/profile-epoch failure, policy-generation failure, or changed snapshot refuses before a child release. Assert that existing equality between profile epoch, authority generation, root-policy generation, and route generation remains required. Assert that only the broker factory can reach B's launch token.
- [ ] **Step 2: Implement the root snapshot source.** Add `load_verified_interactive_profile_epoch_snapshot()` as the root-owned verified profile/epoch API. On every witness call, load it independently from verified `RootPolicy::policy_generation()` and install the composed source from `create_with_routes`; retain no caller-supplied policy or profile data. Test refusal for divergent values (`17` epoch, `41` generation) and for separate changes to each field.
- [ ] **Step 3: Implement route-bound `PILS` and `PILK` dispatch.** Pass the decoded `RouteId` separately to the broker factory, verify it against the root lease/allowed keys/selected seat and `KernelPeer`, preserve the original lease deadline and all B identity fields, and send `PILA` plus exactly one pidfd. Bind a server-owned ordinary-user controller role to that exact verified connection's UID/PID/start/pidfd and selected seat. Require that same live peer for `PILK`; mint the acknowledgement, release exactly once, then send `PILR` success.
- [ ] **Step 4: Prove confirmed-release and cancellation ordering.** Add tests for client close, failed `PILA` send, missing/mismatched/replayed ACK, pidfd mismatch, deadline expiry, broker-instance change, and profile/policy drift. Each closes the gate. Inject B's release-gate refusal after a valid ACK and prove `PILR` refusal, no child execution, and closed scope. Simulate post-release `PILR` delivery loss and prove it remains unknown rather than a false refusal.
- [ ] **Step 5: Persist and query exit state.** Duplicate the pidfd into `InteractiveExitStore` before release. Make that store the sole `waitid(P_PIDFD, ..., WEXITED | WNOHANG)` caller, retain the `siginfo`-derived running/exited/signaled/unknown record, and prove readiness alone supplies no exit status. `PILQ` admits only the original registered controller peer whose current per-message PID/start and live duplicated pidfd match the saved role; copied FDs and same-UID siblings refuse.
- [ ] **Step 6: Register the exit target with the native gate.** Add the `interactive_exit` library and `interactive_exit_test` executable to `privilege/native/CMakeLists.txt`, register the test with CTest, and add both to the format, strict-warning/clang-tidy lint, and test inventories in `gate.sh`. No inventory entry may weaken existing warnings or checks.
- [ ] **Step 7: Run broker, broker-wire, broker-server, interactive-exit, and launch-codec focused targets.** Expected: PASS with the legacy relay unchanged. This completes the first native composition phase and unblocks F's codec/PTY integration.

### Task 3: Queue commands below one interactive parent

**Status:** Draft after phase-one review. Do not start this task while the phase-one role, release, and exit contracts remain under controller review.

**Files:** Create `privilege/native/interactive_command_wire.hpp`, `privilege/native/interactive_command_wire.cpp`, and `tests/native/privilege/interactive_command_wire_test.cpp`. Modify `privilege/native/broker.hpp`, `privilege/native/broker.cpp`, `privilege/native/broker_server.hpp`, `privilege/native/broker_server.cpp`, `privilege/native/broker_wire.hpp`, `privilege/native/broker_wire.cpp`, `tests/native/privilege/broker_test.cpp`, and `tests/native/privilege/broker_server_test.cpp`. Create `tests/native/privilege/interactive_command_test.cpp`.

**Interfaces:** Consumes Task 2's registered parent and the inbox codec created in this task. Produces native-only `QueuedInteractiveCommand` and server-owned `RegisteredSeatController` boundaries.

- [ ] **Step 1: Write failing ownership tests.** Submit two different argv values from one active parent. Assert native-generated distinct request IDs, immutable captured argv, original caller pid/start/cgroup/pidfd retention, and zero parent close/reopen operations.
- [ ] **Step 2: Implement bounded queue and registered controller role.** Cap queue and active records at the existing per-UID/per-route limits. A record becomes claimable once by the active server-owned seat-controller role, expires at the saved parent deadline, and never changes its requester ownership. No endpoint is manufactured for a future CLI.
- [ ] **Step 3: Prove isolation and restart refusal.** Use peer fixtures for a controller relay, unrelated sibling, copied route data, copied stream FDs, expired scope, closed scope, and broker restart. Each refuses without a local fallback.
- [ ] **Step 4: Preserve durable requester ownership.** Record the original requester in `RequesterSubmissionStore`/outcome ownership before challenge exposure so a replacement requester process can later use authenticated status recovery.
- [ ] **Step 5: Run focused broker, requester-submissions, outcomes, and interactive-command tests.** Expected: PASS with no sibling enrollment or implicit local route.

### Task 4: Bind and drain the privileged output plane

**Status:** Draft after phase-one review. Before implementation, the controller must select the already-pinned remote-peer authentication used by the separate output-only transport; this plan does not authorize a generic connection, an SSH fallback, or a controller-owned recipient.

**Files:** Create `privilege/native/command_output.hpp`, `privilege/native/command_output.cpp`, `tests/native/privilege/command_output_test.cpp`. Modify `privilege/native/launcher.hpp`, `privilege/native/launcher.cpp`, `privilege/native/broker_executor.hpp`, `privilege/native/broker_executor.cpp`, `privilege/native/broker.hpp`, `privilege/native/broker.cpp`, `privilege/native/broker_server.cpp`, `privilege/native/target_exchange_wire.hpp`, `privilege/native/target_exchange_wire.cpp`, and their focused tests.

**Interfaces:** Consumes a one-use claimed command, existing `VerifiedRequestOwner`, `Invocation.output_recipient`, durable outcomes, and Task 3's registered seat-controller role. Produces `NativeCommandOutputAttachment`, the distinct target/requester output-relay roles, and `PIOA`/`PIOT` behavior.

- [ ] **Step 1: Write failing attachment and relay-role tests.** Require attachment before the launcher barrier can open. Assert stdin is EOF, stdout/stderr are separate nonblocking pipes, the output recipient matches the saved original requester, and a sibling/controller cannot attach another request or obtain output FDs. Assert that a different controller seat still binds output only to the original requester receiver.
- [ ] **Step 2: Create pipes before commitment.** Retain native pipe ends in the pending record, capture descriptor device/inode/role, and wire only the child write ends to stdout/stderr in `run_pkexec_child`. Do not change stock executable, environment, or closed stdin behavior.
- [ ] **Step 3: Implement the separate authenticated relay.** Bind target pipe-read ownership to `TargetOutputRelayRole` and establish `PORQ`/`PORA` only with the exact saved original requester receiver on a separately authenticated output-only transport. Start bounded concurrent drains before approval. Keep approval/control bytes off both raw data streams, close local copies deterministically, and mark output incomplete on receiver loss without changing a known terminal outcome.
- [ ] **Step 4: Bind the result path.** `PIOT` returns the durable signed target result only after the adapter's independently captured expected binding matches. It never derives an exit code from a pidfd, output closure, or SSH channel state.
- [ ] **Step 5: Test cancellation and recovery.** Before commitment, a failed attachment/relay cancellation must retain `NOT_STARTED` only after native nonexecution proof. After commitment, stream loss retains `COMMITTED`, `EXITED`, or `SIGNALED`; no replay is possible.
- [ ] **Step 6: Run launcher, broker-executor, target-exchange, output, broker-server, outcomes, and requester ownership tests.** Expected: PASS without treating output completion as an approval fact.

### Task 5: Add the isolated VM proof

**Files:** Create `privilege/lab/interactive_scope_suite.cpp`. Modify `privilege/native/CMakeLists.txt`, `privilege/lab/run.sh`, `privilege/lab/guest-run.sh`, and named lab fixture inputs only after exact paths are accepted.

**Interfaces:** Consumes the complete native integration. Produces an isolated guest test named `privilege_interactive_scope_suite`; it does not use live host state, SSH, security keys, production signer, or production enrollment.

- [ ] **Step 1: Add a disposable root cgroup fixture.** Use the existing `privilege/lab/run.sh` host runner and `privilege/lab/guest-run.sh` guest harness to boot the existing disposable guest with software proof material only.
- [ ] **Step 2: Prove parent and process-tree behavior.** Launch one interactive parent, submit two commands, create a child and grandchild, close inherited descriptors, reparent the grandchild, and classify via a fresh credential/pidfd socket. The in-cgroup descendants remain remote; unrelated siblings and copied-descriptor siblings remain local/refused.
- [ ] **Step 3: Prove terminal behavior.** Verify fresh PTY setup, approved termios copy, resize, verified process-group signals, PTY-master loss, pipe EOF/SIGPIPE, and no transfer of SSHD's tty.
- [ ] **Step 4: Prove output and outcome behavior.** Generate concurrent output larger than the bounded drain chunk on both streams. Assert no deadlock, stdin EOF, channel loss after commitment, exact signed terminal state, root-owned outcome retention, and incomplete-output reporting without loss of a known exit/signal.
- [ ] **Step 5: Prove refusal and recovery.** Cover ACK failure, policy/epoch/profile/broker-instance drift, route expiry, restart, descriptor closure, controller loss, and pre/post-commit cancellation classification.
- [ ] **Step 6: Run the named isolated guest target.** Expected: PASS. Rootless unit tests remain supporting evidence only, not positive proof of cgroup or kernel identity behavior.

### Task 6: Run the native acceptance gate and controller review

**Files:** All paths from Tasks 1–5.

- [ ] **Step 1: Run format.** From `privilege/native`: `./gate.sh format`.
- [ ] **Step 2: Run strict build and clang-tidy.** From `privilege/native`: `./gate.sh lint`.
- [ ] **Step 3: Run CTest.** From `privilege/native`: `./gate.sh test`.
- [ ] **Step 4: Run scoped test targets and VM suite.** Re-run every exact failed/fixed target and the isolated `privilege_interactive_scope_suite` after its changes.
- [ ] **Step 5: Run suppression and diff checks.** Run `check_suppressions.sh --changed-since 33560142` and `git diff --check`. Do not add suppressions, warning flags, or configuration changes to pass.
- [ ] **Step 6: Obtain the controller's native review.** Review descriptor ownership, cgroup/kernel identity, pidfd lifetime, queue consumption, output binding, terminal loss, result retention, and test credibility. Re-run every affected gate step after each accepted fix.

## Implementation Sequencing and F Dependencies

1. F may implement the Task 1 Python vectors byte-for-byte now for `PILS`, `PILA`, `PILK`, `PILR`, `PILQ`, and `PILX`. It must retain the existing verified broker socket through the FD-bearing phase-one exchange and treats successful `PILR`, not `PILA`/`PILK`, as release. It implements `PIRQ`, `PIRC`, `PIOA`, `PIOT`, and output relay setup only when Tasks 3 and 4 release their separate codecs.
2. F must install the fresh policy snapshot source before enabling interactive dispatch. No witness is a deliberate refusal state.
3. F must retain the PTY master and proxy terminal operations. Native code receives only the validated fresh slave or three validated pipes.
4. F must claim a queued command once, bind the target/requester output relay before `seat.open()`, and supply the pre-approval `ExpectedExecutionBinding` before accepting the terminal result. The approval-seat process never becomes the output recipient merely because it owns the controller role.
5. F must expose output loss as incomplete output, not as command failure evidence. `ExecutionOutputPump.close() -> None` closes output only; its wrapper owns unknown-outcome cleanup. F must query durable terminal state and must not retry, auto-query status, or use local authentication as fallback.
6. The controller must approve the codec vectors, ordinary-user controller-role bootstrap, queue limits, output backpressure policy, lab target command, and any new `RequesterSubmissionStore`/outcome record fields before Task 2 product work starts.
7. E's proposed broker-independent recovery service and stock-polkit `AUTH_ADMIN` route are not native work in this plan. A future root-only `privilege-maintenance-settle` cross-contract must be mediator-owned, must settle recorded routes/auth/outcomes without execute or retry, and must not create a shared native writer in Tasks 1–4.

## Self-Review

- **Spec coverage:** The plan covers the B policy-witness gap, interactive launch ACK, preserved parent scope, original kernel requester retention, one-use controller claim, separate output plane, closed stdin, durable outcomes, no replay, and disposable-VM proof.
- **Type consistency:** `Broker` mints/consumes interactive authority; the server alone installs policy and registers a controller endpoint; Python holds correlation and transport state only; `Launcher` owns child pipe setup; outcomes retain terminal state.
- **Negative paths:** Every wire family, ACK, descriptor handoff, policy read, scope classification, output attachment, relay loss, and commitment boundary has a named refusal or recovery test.
- **Scope boundary:** Python/CLI/installer/crypto changes remain with the coordinator. B scope files remain untouched. No live root, SSH, hardware, install, restart, or full-suite action appears in this plan's implementation tasks.
- **Checkpoint:** Product implementation waits for the controller's review and explicit release.

## Execution Handoff

Plan complete and saved to `docs/plans/2026-10-29-privilege-native-integration.md`. The agreed execution model is controller-controlled integration and review. Please review the native/Python wire contract and release the checkpoint before any native product code is written.
