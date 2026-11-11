---
kind: plan
status: partial
last_verified: 2026-11-02
---

# Privilege interactive scope implementation plan

The native backend, versioned launch/release/exit codecs, and ordinary CLI/scoped-shell source composition are implemented. Component tests in `tests/native/privilege/scope_test.cpp` and `tests/test_privilege_scope_launch.py` cover policy-witness, deadline, descriptor, and prepared-versus-released checks. The [November 2 build](2026-11-02-inbox-cli-integration.md) adds required PICV registration and a separate same-frontend dispatch thread. Fresh runtime, real SSH, onward behavior, and complete terminal/descendant isolation acceptance remain open. The [current-state digest](../context/current-state.md) and [intent map](../context/intent-map.md) separate completed source from those requirements. Historical unchecked tasks below are not a missing-source inventory.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Start one explicit, unprivileged approval-enabled command tree after ordinary SSH login, then keep remote-routing eligibility bound only to its root-owned cgroup.

**Architecture:** The native scope backend creates a new nondelegated cgroup, starts a root-validated unprivileged command tree behind a release gate, then records the cgroup, launcher pidfd identity, route, and deadline. The broker and Python client own wire encoding, route selection, ordinary-SSH entry, and user-facing composition. The broker passes only a non-forgeable root-validated launch object into this backend. The existing scoped relay remains a separate binary framed SSH transport and is not shell I/O.

**Tech Stack:** C++23, Linux pidfds, cgroup v2, Unix descriptor passing, POSIX terminals and pipes, CMake/CTest, and existing native fixture style.

**Spec:** [Remote approval design](../../plans/remote-privilege-approval-design.md) and [parallel delivery plan](2026-10-29-remote-privilege-parallel-delivery.md).

## Global Constraints

- The installed main release `df471d8` is the working baseline. Only the direct laptop true path has this live acceptance, with main approval and key 0407.
- Keep transport authentication separate from command approval. Preserve the one-hour transport default, 24-hour maximum and original expiry. Each command keeps a fresh request, signature and 120-second approval route.
- Ordinary SSH support starts an explicit approval-enabled command tree after login. It never adopts an existing SSH socket, agent, sibling, terminal, or other pre-existing process tree. Plain onward SSH still carries no scope.
- Root broker records and kernel process/cgroup membership remain authoritative. Environment variables, copied descriptors, terminal labels, and route names do not establish membership.
- Unknown results never resubmit a command or fall back to local authentication. A scoped descendant refuses after expiry, broker restart, disconnect, failed classification, or another uncertain scope result until an explicit close or replacement permits local routing.
- The native child runs as enrolled `ntw` UID 1000 in a new root-owned, nondelegated cgroup. The root-validated launch owns bounded `Argv`, cwd, environment, and standard descriptors. The ordinary-SSH entry's default shell comes from the root-controlled account entry. A reviewed caller may select another approved unprivileged agent or command tree. Raw user values never select UID, GID, route, scope, deadline, or executable at `execve`.
- `RootValidatedInteractiveLaunch` owns the mandatory original target-local monotonic absolute deadline computed from the root lease and policy. It also owns the route ID, broker instance, profile epoch, and policy generation. No launch call accepts a default, optional, relative, renewed, or caller-supplied deadline. Any expiry or mismatch refuses.
- No worker installs, restarts a live service, opens hardware authentication, changes enrolled pins, runs SSH against a live host, or runs root commands. Full suites run only once for an integrated candidate.
- Track B changes only `privilege/native/scope.hpp`, `privilege/native/scope.cpp`, and `tests/native/privilege/scope_test.cpp`. It creates no additional native module. The integrator owns broker composition, wire, CMake, Python codec, package changes, and fixture installation.

## Review Focus

- A terminal disconnect must end terminal I/O but never turn a surviving scoped descendant into a local request; test both a PTY hangup and closed pipe ends.
- A child and grandchild must classify as remote after inherited descriptor closure and after reparenting, while an unrelated sibling stays local.
- A copied shell descriptor, environment value, route identifier, or attempted cgroup migration must not enroll a sibling; classification uses a fresh kernel peer record and cgroup inode.
- A terminal launch must use a fresh PTY allocated and proxied by F. It must never adopt SSHD's existing controlling terminal. Pipe mode must use exactly three distinct non-terminal, correctly directed streams and reject aliases, files, FIFOs in the wrong direction, disconnected sockets, datagrams, and extra descriptors.
- Scope expiry or a different broker instance must leave descendants refusing before any local `pkexec` path. Explicit close is the only route back to local classification.

## Native interface and descriptor contract

The Task 0 controller contract must approve these names before implementation. The values use owning `ReceivedFd` objects and `Argv`, so descriptor transfer and argument lifetime are explicit. The public native API exposes no constructor for the validation proof.

```cpp
enum class InteractiveStdioTopology : std::uint8_t { pty, pipes };

struct InteractiveLaunchRequest final {
    InteractiveStdioTopology topology;
    Argv argv;
    std::string working_directory;
    std::vector<std::string> environment;
};

[[nodiscard]] auto validate_interactive_stdio(
    InteractiveStdioTopology, std::span<const ReceivedFd>) -> Result<void>;
[[nodiscard]] auto validate_interactive_argv(const Argv&) -> Result<void>;
[[nodiscard]] auto validate_interactive_environment(
    const std::vector<std::string>&) -> Result<void>;

class RootInteractiveLaunchContext final {
  public:
    RootInteractiveLaunchContext(const RootInteractiveLaunchContext&) = delete;
    auto operator=(const RootInteractiveLaunchContext&) -> RootInteractiveLaunchContext& = delete;

  private:
    RootInteractiveLaunchContext() = default;
    friend class Broker;
};

class RootValidatedInteractiveLaunch final {
  public:
    RootValidatedInteractiveLaunch(const RootValidatedInteractiveLaunch&) = delete;
    auto operator=(const RootValidatedInteractiveLaunch&) -> RootValidatedInteractiveLaunch& = delete;
    RootValidatedInteractiveLaunch(RootValidatedInteractiveLaunch&&) noexcept;
    auto operator=(RootValidatedInteractiveLaunch&&) -> RootValidatedInteractiveLaunch&;
    ~RootValidatedInteractiveLaunch();

  private:
    InteractiveStdioTopology topology_;
    std::vector<ReceivedFd> stdio_;
    Argv argv_;
    std::string working_directory_;
    std::vector<std::string> environment_;
    RouteId route_id_;
    std::chrono::nanoseconds original_deadline_;
    std::string broker_instance_;
    ProfileId profile_;
    std::uint64_t profile_epoch_{};
    PolicyGeneration policy_generation_{};
    friend class Broker;
};

// F-owned private Broker factory declaration in broker.hpp:
// [[nodiscard]] auto validate_interactive_launch(
//     const KernelPeer&, const Route&, RootInteractiveLaunchContext&,
//     InteractiveLaunchRequest, std::vector<ReceivedFd>)
//     -> Result<RootValidatedInteractiveLaunch>;

class RootInteractiveLaunchAcknowledgement final {
  public:
    RootInteractiveLaunchAcknowledgement(const RootInteractiveLaunchAcknowledgement&) = delete;
    auto operator=(const RootInteractiveLaunchAcknowledgement&)
        -> RootInteractiveLaunchAcknowledgement& = delete;
    RootInteractiveLaunchAcknowledgement(RootInteractiveLaunchAcknowledgement&&) noexcept;
    auto operator=(RootInteractiveLaunchAcknowledgement&&) noexcept
        -> RootInteractiveLaunchAcknowledgement&;
    ~RootInteractiveLaunchAcknowledgement();

  private:
    RequestId scope_id_;
    Nonce acknowledgement_nonce_;
    ProcessIdentity launcher_;
    RouteId route_id_;
    std::string broker_instance_;
    bool unused_{true};
    friend class BrokerStatusServer;
};

class PendingInteractiveScopeLaunch final {
  public:
    PendingInteractiveScopeLaunch(const PendingInteractiveScopeLaunch&) = delete;
    auto operator=(const PendingInteractiveScopeLaunch&) -> PendingInteractiveScopeLaunch& = delete;
    PendingInteractiveScopeLaunch(PendingInteractiveScopeLaunch&&) noexcept;
    auto operator=(PendingInteractiveScopeLaunch&&) -> PendingInteractiveScopeLaunch& = delete;
    ~PendingInteractiveScopeLaunch();

    [[nodiscard]] auto release(RootInteractiveLaunchAcknowledgement acknowledgement)
        -> Result<void>;
    [[nodiscard]] auto cancel() -> Result<void>;
    [[nodiscard]] auto scope() const noexcept -> const Scope&;
    [[nodiscard]] auto launcher_pidfd() const noexcept -> int;
};

[[nodiscard]] auto launch_interactive_scope(
    RootValidatedInteractiveLaunch launch)
    -> Result<PendingInteractiveScopeLaunch>;
```

The three public validators are pure and return no authority. They let B test descriptor, `Argv`, and environment policy without a root cgroup.

Only the F-owned `Broker` factory can create `RootInteractiveLaunchContext`. Only a successful `validate_interactive_launch` call can return `RootValidatedInteractiveLaunch`. The factory requires the existing opaque `KernelPeer`, root context, and an active root lease from the same kernel-authenticated broker packet.

It copies the mandatory original absolute deadline, route ID, broker instance, profile epoch, and policy generation from that lease. It rejects an expired lease or any identity mismatch.

The opaque launch stores owned strings and `Argv`, not views. It rejects embedded NUL, over-limit counts or sizes, duplicate environment names, malformed names, relative or unsafe working directories, commands outside the root-approved unprivileged policy, and any topology not listed below.

Only `BrokerStatusServer` can mint `RootInteractiveLaunchAcknowledgement`. It does so once, after it sends the exact success frame and exactly one matching pidfd, then receives a matching authenticated client acknowledgement. The acknowledgement binds scope ID, a fresh nonce, launcher PID/start identity, route ID, and broker instance. `PendingInteractiveScopeLaunch::release` consumes it once and rechecks those fields, plus the launch's profile epoch, policy generation, original deadline, and current broker instance, before opening the gate. Failure, replay, expiry, or any mismatch cancels the pending launch and preserves refusal.

The root controller chooses the ordinary-SSH default shell from the `ntw` account entry. That shell may run `ntw` dotfiles.

The validated environment includes `HOME`, `USER`, `LOGNAME`, `SHELL`, `TERM`, `COLORTERM`, `LANG`, `LC_*`, and `TZ`. It then builds `PATH=/home/ntw/.local/bin:/usr/bin:/bin` so installed `pkexec-queued` remains reachable.

It never forwards `BASH_ENV`, `ENV`, `LD_*`, `PYTHON*`, `SSH_AUTH_SOCK`, `XDG_RUNTIME_DIR`, `DISPLAY`, `WAYLAND_DISPLAY`, or arbitrary broker environment.

The descriptor schema is bounded and ordered before `fork`:

| Topology | Received descriptors | Child standard descriptors | Rejected |
| --- | --- | --- | --- |
| `pty` | exactly one fresh `O_RDWR`, non-`O_PATH` PTY slave from F's proxy | `0`, `1`, and `2` all duplicate that slave; child calls `setsid()` then `TIOCSCTTY` | SSHD's terminal, PTY master, more than one descriptor, terminal used in pipe mode, aliases outside this one allowed PTY identity |
| `pipes` | exactly three distinct descriptors: `stdin` readable FIFO/connected `SOCK_STREAM`, `stdout` writable FIFO/connected `SOCK_STREAM`, `stderr` writable FIFO/connected `SOCK_STREAM` | `0`, `1`, and `2` in that exact order | terminal, regular file, `O_PATH`, wrong direction, unconnected/datagram socket, aliased output, extra/missing descriptor |

The child duplicates only those standard descriptors after `setgroups`, `setgid`, and `setuid`, closes every descriptor from 3 upward with `close_range`, changes to the approved directory, builds the validated environment, and executes the validated `Argv`. It sets `PR_SET_PDEATHSIG` before release. In PTY mode it creates a session and controlling terminal so terminal signals reach the command tree's process group. In pipe mode it creates a new process group but has no controlling terminal; only broker-mediated cancellation may signal that group. The scope cgroup stays root-owned and nondelegated. The broker records the cgroup inode, root-created launcher pid/start identity, pidfd, route ID, and original absolute deadline before opening the release gate.

F allocates the fresh PTY pair and retains the master for its SSH-side proxy. It copies approved terminal attributes to the fresh slave, forwards `SIGWINCH` as `TIOCSWINSZ`, and relays terminal input/output without handing the SSHD controlling terminal to the new command tree. It sends terminal hangup, interrupt, quit, stop, continue, and termination events only to the verified interactive process group, using the recorded pidfd identity and route lifetime. Proxy failure closes the fresh PTY master and reports terminal loss; it never reclassifies the scoped command tree as local.

Terminal loss closes only I/O. PTY hangup follows normal terminal signal delivery; closed pipe ends cause ordinary `SIGPIPE` or EOF behavior. Neither event changes the cgroup record from active while the route is still live, so surviving children and reparented grandchildren remain remotely classified. Closing, expiry, broker-instance change, or an untrusted classification result changes the disposition to refusal, never local. Explicit close first writes the durable closed record and then asks the integrator-owned lifecycle to terminate the cgroup with `cgroup.kill`; a failed termination leaves the record closed and descendants refusing.

## Task 1: Freeze the controller boundary and F-owned factory

**Files:**

- Modify: `privilege/native/scope.hpp`
- Modify: `tests/native/privilege/scope_test.cpp`
- Handoff only: integrator-owned native broker/server/wire files, `lib/privilege_route_client.py`, `lib/privilege_scope_launch.py`, and their tests

**Interfaces:**

- Consumes: Task 0's approved unprivileged-command policy, `ntw` account-entry shell rule, cwd/environment allowlist, maximum sizes, mandatory root-lease deadline and identity fields, F-owned broker factory, and versioned launch fixture grammar.
- Produces: the declarations in **Native interface and descriptor contract**, plus fixture inputs and expected outcomes for F's Python codec and broker response tests.

- [ ] **Step 1: Write compile-time interface tests**

Add `requires` checks for the move-only `RootValidatedInteractiveLaunch`, move-only `RootInteractiveLaunchAcknowledgement`, move-only `PendingInteractiveScopeLaunch`, and the exact `launch_interactive_scope(RootValidatedInteractiveLaunch) -> Result<PendingInteractiveScopeLaunch>` signature. Confirm that neither proof class is publicly constructible, that release requires the acknowledgement, and that no launch path accepts a raw descriptor, UID, route string, unchecked `Argv`, or optional/default deadline.

- [ ] **Step 2: Write failing descriptor-policy tests**

In `scope_test.cpp`, call the three public pure validators with `openpty`, `pipe2`, and `socketpair` fixtures. Prove valid descriptor shape, bounded valid `Argv`, and valid environment entries. Prove refusal for every rejected schema case in the table, malformed cwd/environment data, forbidden environment names, duplicate names, unsafe path, unapproved `Argv`, and extra ancillary descriptors. Add compile-only non-forgeability checks for the context, launch proof, and acknowledgement. Test private backend refusal helpers only with primitive validated-record fields; never construct a root context, launch proof, acknowledgement, or root cgroup in this native test.

- [ ] **Step 3: Give F versioned fixture exchanges before implementation**

Hand F an immutable fixture table, not a change to shared wire files: proposed `PILS\x01` launch request, success, client acknowledgement, and refusal vectors for PTY and pipes; topology byte; exact descriptor count and order; bounded `Argv`, cwd, and allowlisted environment fields; immutable route ID, scope ID, original deadline, broker instance, profile epoch, policy generation, launcher PID/start identity, acknowledgement nonce, and one returned pidfd on success. A refusal transfers zero descriptors. F owns final magic selection, Python encoding/decoding, broker socket composition, trusted factory, acknowledgement protocol, and SSH PTY proxy.

- [ ] **Step 4: Run the focused test to verify it fails**

Run from `privilege/native`: `cmake --build --preset gate --target privilege_scope_test && ctest --preset gate --output-on-failure -R '^privilege_scope_test$'`

Expected: FAIL until the new native declarations and backend exist.

- [ ] **Step 5: Stop for controller-contract approval**

Do not implement Task 2 until the integrator confirms the root-validated command policy, mandatory lease fields, account-entry shell rule, F-owned trusted factory, one-use acknowledgement protocol, fresh-PTY proxy contract, proposed `PILS\x01` fixture grammar, close ordering, and F's separate root-I/O data-plane design.

### Task 2: Implement the bounded interactive command-tree backend

**Files:**

- Modify: `privilege/native/scope.hpp`
- Modify: `privilege/native/scope.cpp`
- Modify: `tests/native/privilege/scope_test.cpp`

**Interfaces:**

- Consumes: the approved Task 1 contract and the existing `ReceivedFd`, `Scope`, pidfd, root-owned cgroup, durable-scope-record, and release-gate mechanisms. B compiles against the opaque F-owned proof and acknowledgement interfaces but does not require F's root fixture to implement or review this backend.
- Produces: `launch_interactive_scope`, `PendingInteractiveScopeLaunch`, and `classify_caller` behavior that is independent of inherited descriptors.

- [ ] **Step 1: Implement validation before process creation**

Add separate interactive descriptor validators. Reuse no relay validator as its two-descriptor framed-stream rules intentionally differ. Validate and duplicate each accepted descriptor with `F_DUPFD_CLOEXEC`; preserve descriptor ownership on every error path.

- [ ] **Step 2: Implement the fixed shell child and release gate**

Mirror the existing root-created cgroup, ready pipe, pidfd, durable `ScopeRecord`, and release ordering. Persist the root-validated route ID, mandatory original deadline, broker instance, profile epoch, and policy generation before any gate can open. The child drops to `ntw`, configures only the approved standard descriptors/session state, clears all other descriptors, applies the bounded environment and working directory, and calls `execve` only for the validated bounded `Argv`. Return a pending launch until F sends the exact success with exactly one pidfd, receives the authenticated client acknowledgement, and supplies the matching one-use acknowledgement proof.

- [ ] **Step 3: Implement explicit cancellation and closure behavior**

On missing, failed, replayed, expired, or mismatched acknowledgement, close the release gate, terminate and reap the launcher, and write the refusal record. On explicit close, persist `closed` before cgroup teardown. Do not erase the cgroup identity or make failed teardown local. Do not attach any existing process, migrate a caller into the cgroup, or infer membership from an inherited descriptor.

- [ ] **Step 4: Run the focused test to verify it passes**

Run from `privilege/native`: `cmake --build --preset gate --target privilege_scope_test && ctest --preset gate --output-on-failure -R '^privilege_scope_test$'`

Expected: PASS for pure validation, compile-time non-forgeability, and backend refusal-helper cases without a live broker, SSH connection, root service, root cgroup, PTY proxy, or authentication request.

- [ ] **Step 5: Commit the isolated native change**

```bash
git add privilege/native/scope.hpp privilege/native/scope.cpp tests/native/privilege/scope_test.cpp
git commit -m "feat: add bounded interactive scope launch"
```

### Task 3: F proves the root cgroup and PTY proxy in a disposable VM

**Files:**

- Create: `privilege/lab/interactive_scope_suite.cpp`
- Modify: F-owned native CMake test registration and disposable-VM gate wiring
- Handoff only: F-owned broker/controller and Python integration tests

**Interfaces:**

- Consumes: Task 2's compiled backend, the F-owned trusted factory and acknowledgement protocol, a disposable VM with root-owned cgroup v2, and the existing `KernelPeer::receive`, `classify_caller`, `verify_scope`, and `close_scope` contracts.
- Produces: the root-cgroup/PTY/proxy proof required for integrated acceptance. This is F-owned and pending after B's independent code and unit review.

- [ ] **Step 1: Write failing process-tree fixtures**

In `privilege/lab/interactive_scope_suite.cpp`, start the F-owned broker factory in a disposable VM, launch a real root-owned scope, then create a child and grandchild. Close inherited shell descriptors and reparent the grandchild before classification through a fresh `SO_PASSCRED`/`SO_PASSPIDFD` socket. Create an unrelated sibling and a sibling holding duplicated stream descriptors and route bytes. Assert remote only for the in-cgroup child/grandchild and local for every sibling.

- [ ] **Step 2: Add terminal-loss and signal assertions**

For F's fresh PTY, close the proxy master and assert the command tree receives terminal hangup while a deliberately surviving descendant remains remote. Assert F's fixture copies terminal attributes, propagates resize through `TIOCSWINSZ`, and sends hangup, interrupt, quit, stop, continue, and termination only to the verified process group. For pipes, close reader/writer ends and assert EOF or `SIGPIPE` behavior without changing the descendant's classification. Prove that SSHD's original controlling terminal was never transferred.

- [ ] **Step 3: Add refusal-state assertions**

Advance the original absolute deadline, replace the broker instance, profile epoch, or policy generation, and explicitly close the scope. In each case, assert child/grandchild classification is `refuse` before any wrapper can begin local authentication. Send success without client acknowledgement, no pidfd, a mismatched pidfd, a stale nonce, and a replayed acknowledgement; each must cancel before the gate opens. After explicit close and completed teardown, assert a fresh process outside the old cgroup returns the existing local disposition.

- [ ] **Step 4: Run the focused test to verify it passes**

Run F's disposable-VM prerequisite gate, then its linked `interactive_scope_suite` target and test registration. The exact CMake link request and VM command are F-owned and must be approved before the suite is added. Do not substitute rootless `privilege_scope_test` for this proof.

Expected: PASS for real process-tree, descriptor closure, reparenting, terminal-loss, expiry, broker-instance/profile/policy change, acknowledgement failure, and sibling-isolation cases in the disposable VM.

- [ ] **Step 5: Hand off integration requirements to F**

Provide the test names, proposed `PILS\x01` fixtures, and these non-negotiable integration assertions: F sends no shell descriptor over the scoped relay stream; it sends and receives no root command output on the approval control stream; exact success plus one pidfd and a matching authenticated acknowledgement are required before release; an uncertain launch result is refusal; the fresh PTY proxy forwards termios, resize, and verified process-group signals; and ordinary SSH remains outside the cgroup unless it explicitly starts the approved command tree.

### Task 4: Run the scoped native gate and obtain review

**Files:**

- Modify: `privilege/native/scope.hpp`
- Modify: `privilege/native/scope.cpp`
- Modify: `tests/native/privilege/scope_test.cpp`

- [ ] **Step 1: Run format**

Run from `privilege/native`: `./gate.sh format`

Expected: PASS.

- [ ] **Step 2: Run strict native lint**

Run from `privilege/native`: `./gate.sh lint`

Expected: PASS with C++23, strict warnings as errors, and shipped strict clang-tidy.

- [ ] **Step 3: Run native tests**

Run from `privilege/native`: `./gate.sh test`

Expected: PASS with `ctest --preset gate --no-tests=error`.

- [ ] **Step 4: Run changed-line suppression checks**

Run from `privilege/native`: `/home/ntw/.codex/plugins/cache/agent-plugins-local/writing-cpp/0.1.0+local.65f4a9fdaf870b4d/skills/writing-cpp/check_suppressions.sh --changed-since c2723a2`

Expected: PASS. Any `NOLINT`, cast, `memcpy`, or placement `new` must satisfy the C++ conventions without editing project configuration.

- [ ] **Step 5: Request the controller-provided independent review**

Review the three native files against descriptor ownership, fork safety, cgroup membership, pidfd identity, signal delivery, terminal-loss behavior, and the rule that a scoped process never falls back to local authentication. Re-run every affected gate step after a fix.

## Integrator handoff: root execution I/O remains separate

The present privileged launcher cannot carry an authenticated command I/O plane. `run_pkexec_child` replaces stdin with `/dev/null`, keeps only internal barrier/turn/lease descriptors, and does not define authenticated forwarding for stdout or stderr. The existing scoped relay's stdin/stdout are a binary approval-control stream. It cannot be reused for shell I/O or root command output without corrupting the protocol and weakening the checked process boundary.

F must add a separate authenticated command-I/O capability and a controller-owned stream lifetime before enabling a general live command CLI.

That work must bind input, output, and error to the exact request, route, scoped caller, pidfd, cgroup, and deadline. It must distinguish command exit status from transport failure and close all copies deterministically.

Data-plane descriptors must not authorize scope membership. A lost result must be reported as unknown, not trigger a command rerun or local authentication. `PILS\x01` fixtures describe only unprivileged shell launch; they are not a root-command stream protocol.

## Self-review

- **Spec coverage:** The plan covers an explicit fresh command tree, kernel-only membership, mandatory original deadlines, broker/profile/policy identity, one-use acknowledgement before release, root-validated bounded `Argv`, terminal and pipe behavior, fresh-PTY proxy requirements, descriptor closure, reparenting, sibling isolation, expiry/restart refusal, and the separate root-I/O requirement. It deliberately assigns broker dispatch, wire implementation, CMake, Python codec, VM proof, installation, SSH use, root activity, and rollout to F.
- **Step scan:** Every implementation task names a concrete signature, fixture, test condition, or gate command. The controller contract is an explicit blocking checkpoint before product code.
- **Type consistency:** `RootValidatedInteractiveLaunch` owns descriptors, `Argv`, lease identity, and deadline; `RootInteractiveLaunchContext` and `RootInteractiveLaunchAcknowledgement` have no public constructor; `PendingInteractiveScopeLaunch` consumes the acknowledgement for release; `Scope` remains the kernel-derived identity passed to classification.
- **Review Focus:** Each listed failure mode has a named test in Task 1 or Task 3.
- **Proportion:** The plan gives the contract and tests that an implementer cannot infer from the existing headless launcher, without embedding the implementation body.

## Execution Handoff

The reviewed backend is integrated. Resume at the remaining Task F ordinary-shell composition and complete terminal/process-tree acceptance. Preserve root-controlled integration and review; no live action follows from this plan's source completion.
