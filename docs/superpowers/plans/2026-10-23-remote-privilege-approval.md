---
kind: plan
status: partial
last_verified: 2026-11-02
---

# Remote Privilege Approval Implementation Plan

Native, Python, UI, and lifecycle components are substantially integrated. The [architecture](../../architecture/remote-privilege.md) records completed behavior and the new inbox/PICV, ordinary CLI, and shell/status source integration. The [accepted proof](../../proof/2026-11-01-direct-queued-software-seat-proof.md) establishes five bounded original-requester software-seat cases on its older frozen source. This broad product plan remains open for fresh runtime acceptance, real SSH, onward, crash/reboot, physical acceptance, and release work. Use the [intent map](../../context/intent-map.md) for current order. Historical unchecked tasks below are requirements, not proof that their source is absent.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Approve one remote root invocation with one combined PIN/approval submission and one touch at the owner's current seat, using either existing key.

**Architecture:** A root broker owns the command, polkit subject, nonce and outcome. The seat signs a complete invocation; the target verifies it before starting stock pkexec. Stock polkit runs against an enrolled immutable policy image, with remote approval disabled during policy-changing maintenance.

**Tech Stack:** Linux, stock polkit 127, systemd, C++23 with Qt Core/DBus, a separately pinned OpenSSH 10.6p1 crypto helper, Python 3.14 standard library, shell, QML and JavaScript. A disposable QEMU guest provides real root/setuid integration without modifying the host authority.

**Spec:** [Approved design](../../../plans/remote-privilege-approval-design.md), revision `d4729fa`; [read-only policy audit](../../../machines/polkit-policy-audit-2026-10-23.md). Read both before executing a task.

## Global Constraints

- Support laptop → main, main → laptop, and either seat → basement. Either 0406 or 0407 can be selected at either seat.

  Also support laptop approval of a main request relayed onward to basement.
- The requesting account is `ntw`, and the execution account is root. Basement is not an approval seat. Version 1 root commands are noninteractive, with stdin closed.
- A connection defaults to 600 seconds. A pending invocation defaults to a 120-second approval deadline. Both remain finite, configurable and capped by root-owned policy; reuse never renews either.
- Keep polkitd, its backend libraries and `/usr/bin/pkexec` stock. Install no blanket allow rule.

  Preserve native denials, administrator selection, local PAM, `/etc/pam.d/sudo` and existing key registrations.
- Basement root SSH remains restricted to main's `100.64.0.10`. Do not widen it, change ordinary SSH configuration, forward a general agent or make the SSH signer authorize root.
- Require a fresh hardware approval before every managed pkexec, including implicit authorization. Require cryptographically verified UP and UV flags, the enrolled SK key/application and the full signed invocation.
- Before any physical key operation, announce its seat, selected key and purpose; check the queue and pending pkexec immediately before use. Never create credentials automatically or spend a real PIN retry in a negative test.
- No remote-routing failure may select local PAM, a target-screen dialog, another key or a terminal PIN.

  An explicitly closed scope restores the ordinary wrapper path.
- Preserve existing SSH capability version 3. Remote privilege uses a separate UI capability, heading and initially amber accent, with the same layout. Keep complete route, account, selected key, command, expiry and request ID available.
- Work in this isolated worktree. Runtime Python stays standard-library only. Apply the language skills and their native/Python gates when implementation starts.
- Building is authorized only after plan review. This plan prepares an inactive release; live enrollment, daemon restarts, installation and physical acceptance require a separately authorized rollout.

## Review Focus

- A package update from an approved root command must disable new remote requests and settle authentication before touching policy, without waiting for that command's whole runtime. Tasks 2 and 9 test this.
- A descendant that closes descriptors or becomes reparented must retain its remote scope; a copied descriptor must not enroll a sibling. Tasks 3 and 6 test this.
- A lost response after commitment must never be reported as confirmed nonexecution or automatically resubmitted. Tasks 3, 5 and 9 test this.
- A valid UTF-8 command can become invalid when stock pkexec shortens its display string. Task 4 rejects that case before PIN entry.
- A missing runtime policy directory can become a new policy source after enrollment. Task 2 tests all eight directories, including absent sources and host-side edits during approval.

---

## Delivery order and file responsibilities

Tasks 1–4 form the isolated native proof. All four must pass before production work in Tasks 5–9. Tasks 2 and 4 may run in parallel after Task 1; Task 3 consumes Task 2's completed authority/profile interface. The coordinator runs the combined proof milestone after all four tasks pass. Tasks 6 and 7 may run in parallel once their Task 4/5 contracts are fixed. One coordinator integrates changes; workers own only their listed files and must preserve others' edits.

| Files | Responsibility |
|---|---|
| `privilege/lab/`, `tests/privilege_lab.py` | Authenticated guest image, isolated root harness and bounded reports |
| `privilege/native/types.hpp`, `protocol.*` | Typed records, canonical bytes and error/result contracts |
| `privilege/native/policy_image.*`, `authority_instance.*` | Snapshot integrity, eight policy sources and authority identity |
| `privilege/native/launcher.*`, `polkit_agent.*`, `scope.*`, `outcomes.*` | Protected owned processes, exact agent conversation, cgroups and durable commitment |
| `privilege/crypto/` | Independent approval signer, offline verifier and broker identity signer |
| `privilege/native/broker.*`, `broker_main.cpp` | Root-owned policy, routes, one-use requests and local RPC |
| `lib/privilege_*.py`, `bin/privilege-seat` | Unprivileged transport, CLI, seat controller and PIN handoff |
| `ssh-askpass/plugin/PrivilegeModel.js`, `PrivilegeCard.qml` | Verified root-command card; shared shell handles presentation |
| `privilege/systemd/`, `privilege/packaging/`, `lib/privilege_install.py` | Root artifacts, maintenance, compatible user release and rollback |

New files in this table are proposed interfaces, not existing implementation. Do not refactor unrelated SSH modules.

## Shared interfaces and implementation choices

These are builder choices within the approved design, not additional owner requirements.

- Use `Result<T> = std::expected<T, Error>` in `types.hpp`. `Error` distinguishes invalid input, unsupported operation, denial, expiry, cancellation, unavailability and unknown execution outcome.
- Define `Invocation`, `Challenge`, `Approval`, `Route`, `ProfileId`, `AuthorityInstance`, `Scope`, `OwnedJob`, `ExecutionResult` and `Limits` in `types.hpp`.

  Also define `RequestId` and `RouteId` as 16-byte values, `Bytes` as `std::vector<std::byte>`, `ByteView` as `std::span<const std::byte>` and `Argv` as `std::vector<Bytes>`. Each task owns the additional domain types named in its Interfaces block. It declares their fields in its public header before a dependent task starts.

  `Invocation` includes the ordered argument bytes, held executable identity, working-directory/environment/stdin policy and output recipient. `Challenge` includes every signed field listed in the spec.
- Execution states are `not-started`, `committed`, `finished` and client-side `unknown`. Store child exit status or signal separately. An unavailable outcome record is `unknown`.
- Protocol version 1 uses a four-byte big-endian frame length and fixed-order, length-prefixed binary fields. Limits: 65,536-byte frame; 64 arguments; 4,096 bytes per argument; 16,384 aggregate argument bytes; 16,384 rendered command bytes. Refuse excess before PIN entry. The full schema and golden vectors live in `privilege/protocol-v1.json`.
- Root policy may lower the hard ceilings of 86,400 seconds per route and 600 seconds per approval. Defaults remain 600 and 120 seconds. Bound pending jobs to 16 per requesting UID and active routes to 8 per UID; refuse saturation without retry.
- Use the four distinct namespaces `omarchy-privilege-challenge-v1`, `omarchy-privilege-origin-v1`, `omarchy-privilege-route-v1` and `omarchy-privilege-approval-v1`. Software broker keys cannot satisfy approval verification.
- Root RPC uses a mode-0660 Unix `SOCK_SEQPACKET` socket at `/run/omarchy-privilege/broker.sock`, owned by root and group wheel. Root policy still checks exact UIDs. Use kernel per-message credentials, pidfds and cgroup identity; a supplied UID, PID or route name is never proof.
- Seat runtime files live below `$XDG_RUNTIME_DIR/omarchy-privilege/`, mode 0700. Root state and identities live below `/var/lib/omarchy-privilege/`; policy lives below `/etc/omarchy-privilege/`. Reject symlinked or incorrectly owned root inputs.
- The launcher enters `/` and invokes stock pkexec with `--keep-cwd` so the root command observes `/`; otherwise pkexec would enter root's home. Root invocations use stdin `/dev/null` and the stock pkexec environment rules. Show that policy before approval. Do not forward arbitrary client or desktop environment variables.
- Keep the existing turn schema and kinds. Both the seat’s root-approval turn and the target’s later authentication turn use kind `pkexec`.

  Queue labels are bounded summaries, at most 120 characters. They name requester, target/account, seat and key, with a request-ID reference. Never put full argv or a 16,384-byte rendered command in the existing 4,096-byte entry.

  A separate authenticated, request-bound context channel provides full inspection in every card state, including queue and wait states. The summary is not the approval record. The two turns must never be held simultaneously for the same job.

  The privilege controller owns its own cancellation protocol. Do not reuse SSH PIN peer authentication.
- Trusted enablement uses root-owned `/etc/omarchy-privilege/installed` and `/var/lib/omarchy-privilege/mode`. No marker, state directory or feature cgroup means never installed and preserves the ordinary local wrapper.

  Write a valid `disabled` record only after explicit closure of every scope. An `enabled` or `maintenance` record requires broker classification. An absent broker, missing or malformed mode, ownership error, or incomplete install or rollback refuses.

  Maintenance keeps former remote scopes refusing until explicit closure or replacement. A live broker can confirm an unrelated local caller. Remove the installed marker last during clean uninstallation, after all scoped state is settled.
- The new UI endpoint is `privilege-seat`, reporting exactly `{"version":1,"completeContext":true,"requestCleanup":true,"combinedApproval":true,"boundInvocation":true}`. Existing `ssh-askpass-seat` version 3 stays unchanged.

Report variables in the assertion blocks below are the corresponding `LabReport` fixtures; unit cases use deterministic fake reports and native cases use `PrivilegeVM.run_suite`. The `verify_image` assertion is a pure validation case in Task 1, using a locked image fixture and `pytest.raises(ValidationError)`. Guest success checks require independent native assertions and kernel/D-Bus observations; fake report parsing tests are not native-proof evidence. The Task 7 block is Node model-test pseudocode against the declared UI interface.

### Task 1: Build the disposable native-proof harness

**Files:** Create `privilege/lab/image.lock`, `privilege/lab/prepare.sh`, `privilege/lab/run.sh`, `privilege/lab/guest-run.sh`, `privilege/native/CMakeLists.txt`, `privilege/native/types.hpp`, `tests/privilege_lab.py`, `tests/test_privilege_lab.py`. Modify `.gitignore`, `Makefile` and `pyproject.toml` for private build output and explicit checks.

**Interfaces:** Produce Python `verify_image(path: Path, lock: ImageLock) -> None`, which raises `ValidationError` for failed signature/digest verification, and `PrivilegeVM.run_suite(name: str) -> LabReport`, with `LabReport.passed: bool`, `checks: dict[str, bool]` and `events: tuple[LabEvent, ...]`. Produce opt-in `make test-privilege-native` and unprivileged `make gate-privilege`; routine tests never boot a VM or open HID. All VM-dependent Python cases require `OMARCHY_PRIVILEGE_LAB=1`; ordinary unit cases use fake transports and report fixtures. Define `LabEvent` as a frozen record with phase, request ID and outcome strings, with no secrets or full argv.

- [ ] **Step 1: Write failing harness tests.** `test_guest_manifest_rejects_unverified_image`, `test_guest_has_real_setuid_transition`, `test_guest_has_no_host_mount_or_usb`, and `test_guest_report_is_bounded` assert signature/digest refusal, a real UID-1000 to root pkexec transition inside the guest, no host filesystem/USB exposure, and refusal of oversized or malformed reports.
```python
with pytest.raises(ValidationError):
    verify_image(image_with_wrong_digest, locked_image)
assert bootstrap.checks["real_setuid_transition"]
assert bootstrap.checks["no_host_directory_or_usb"]
```

- [ ] **Step 2: Run the harness tests and record the expected failures.** Run `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_lab.py`. Missing harness implementations must fail; no live polkit call is allowed.
- [ ] **Step 3: Implement the harness and native build gate.** Use an official Arch cloud image with its detached signature verified against an already trusted Arch keyring. Pin its immutable filename and SHA-256 in `image.lock`. Verification failure stops preparation. Do not import an unverified signing key.

  Prepare signed guest packages, including stock polkit `127-3`, in a disposable overlay. Turn networking off for Tasks 1–8 proof runs. Task 9 may use guest-only Unix-socket Ethernet links without host TAP, NAT or host-port forwards.

  Transfer reviewed inputs on a generated read-only ISO. Expose no host directory through 9p or virtiofs. Preflight QEMU, image/signature verification, seed/ISO tools and native toolchain availability. Missing tools must be reported before a run, never installed silently on the host.

  Limit QEMU to two virtual CPUs and 4 GiB memory. Use KVM when available and TCG otherwise. Keep all files in ignored, private `.privilege-build/` with a `.nobackup` marker.

  Guest root operations use a bounded serial test protocol, never host pkexec or real SSH credentials. Use a separate guest-only filesystem with fs-verity enabled for snapshot tests. Record image, package, toolchain and source hashes in the report.
- [ ] **Step 4: Verify the harness.** Run the Python tests, then `OMARCHY_PRIVILEGE_LAB=1 make test-privilege-native SUITE=bootstrap`. Expect all named checks true. `gate-privilege` must run clang-format, strict-warning builds, clang-tidy and CTest under the C++ skill; initial native targets test only declared interfaces.
- [ ] **Step 5: Commit only this task's files.** Use commit message `test: add isolated privilege authority lab`.

### Task 2: Prove the immutable stock-policy profile and maintenance transition

**Files:** Create `privilege/native/policy_image.hpp`, `policy_image.cpp`, `authority_instance.hpp`, `authority_instance.cpp`, `privilege/lab/policy_suite.cpp`, `privilege/policy-profile-v1.json`, `tests/test_privilege_policy_image.py` and `tests/native/privilege/policy_image_test.cpp`.

**Interfaces:** Consume Task 1's `PrivilegeVM` and types. Produce `capture_profile(const ProfileSources&) -> Result<ProfileManifest>`, `activate_profile(const ProfileManifest&) -> Result<AuthorityInstance>`, `verify_instance(const AuthorityInstance&) -> Result<void>` and `enter_maintenance() -> Result<void>`. Declare `ProfileSources` and `ProfileManifest` in `policy_image.hpp`; `ProfileSources` contains the eight absolute source paths and compiled-path evidence. `ProfileManifest` binds source ordering, executable/action mappings, source/build paths, image digest and reviewed non-retention evidence. Production caller admission later consumes `verify_instance`.

- [ ] **Step 1: Write failing profile tests.** `test_all_eight_sources_are_covered`, `test_host_edit_cannot_change_active_profile`, `test_retained_or_dynamic_profile_is_not_admitted`, `test_policy_denials_and_admins_survive`, `test_corrupt_image_refuses`, and `test_update_waits_for_auth_not_command_runtime` assert the exact spec boundaries.

  Include sources absent at capture, escaping symlinks, ambiguous `exec.path` and `exec.argv1`, helper-generated decisions, an earlier rule followed by `NO`, and unrelated retained local actions.
```python
assert policy.checks["all_eight_sources_covered"]
assert policy.checks["host_edit_cannot_change_pending_decision"]
assert policy.checks["maintenance_waits_for_auth_not_command"]
```

- [ ] **Step 2: Run the tests and observe refusal/missing-function failures.** Run `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_policy_image.py`, then the failing guest suite `SUITE=policy` through Task 1.
- [ ] **Step 3: Implement a reviewed-profile manifest and root-only image preparer.** Build SquashFS, enable and measure fs-verity, and bind the measured digest to the manifest. Do not certify arbitrary JavaScript automatically. Require an enrolled manifest produced from complete source review.

  Preserve every native decision except explicitly reviewed `_KEEP` to non-KEEP conversions at the existing return point. Start a fresh, stock guest authority with private read-only binds over all eight verified source directories, including empty sources.

  Check image and mount identity, plus the D-Bus owner’s PID and start identity. Entering maintenance persistently disables new admission, settles authentication, removes snapshot binds and restarts into live policy.

  A failed update or reboot stays disabled. Do not implement a custom polkit binary or early allow rule.
- [ ] **Step 4: Verify the complete policy suite.** Run the unit tests, `make gate-privilege` and `OMARCHY_PRIVILEGE_LAB=1 make test-privilege-native SUITE=policy`. Require proof that host writes cannot change pending decisions, new live-policy actions work in maintenance, and a new snapshot is needed before remote re-enablement.
- [ ] **Step 5: Commit only the profile deliverable.** Use `feat: prove stock polkit policy snapshot isolation`.

### Task 3: Prove the owned launcher, scope and commitment boundary

**Files:** Create `privilege/native/launcher.hpp`, `launcher.cpp`, `polkit_agent.hpp`, `polkit_agent.cpp`, `scope.hpp`, `scope.cpp`, `outcomes.hpp`, `outcomes.cpp`, `privilege/lab/authority_suite.cpp`, `privilege/lab/scope_suite.cpp`, `tests/test_privilege_authority.py`, `tests/test_privilege_scope.py` and `tests/native/privilege/outcomes_test.cpp`.

**Interfaces:** Consume `AuthorityInstance` and Task 1 types. Produce `prepare_job(const Invocation&, const Scope&) -> Result<OwnedJob>`, `commit_job(OwnedJob&, const ApprovalReceipt&) -> Result<ExecutionResult>`, `cancel_job(RequestId) -> Result<ExecutionResult>`, `query_outcome(RequestId) -> Result<ExecutionResult>`, `launch_scope(const Route&, const Argv&) -> Result<Scope>` and `classify_caller(const KernelPeer&) -> Result<ScopeClassification>`. `ApprovalReceipt` is a test-only verifier result until Task 4 supplies real cryptographic validation. Declare `KernelPeer`, `ScopeClassification` and `ApprovalReceipt` in the task headers: credentials/PID/start/cgroup identity; local/remote/refuse with route ID; and verified request/key/profile/deadline, respectively. Construct receipts only through the offline verifier in production.

- [ ] **Step 1: Write failing authority, scope and outcome tests.** Cover a root response sender with subject UID `ntw`. Reject a non-root sender, a UID-0 argument, a cross-job cookie and a disallowed identity.

  Cover agent death with no fallback, native denial and implicit authorization, ptrace and memory-write attempts, PID reuse, caller real UID and environment, and FD 9 release at command start.

  Reject relative paths, requester-writable executables or ancestors, executable replacement, unsupported invocation forms and invalid permissions before PIN entry. Verify `/` with a real guest command, not only launcher state.

  Scope tests cover child and grandchild processes, closed descriptors, reparenting, sibling descriptor theft, unauthorized cgroup migration, restart refusal records and explicit closure.

  Outcome tests race cancellation, seat lock, disconnect and expiry against the durable startup-barrier decision. Add minimal fixture seat/requester controllers now. Prove simultaneous reverse-route requests do not deadlock and seat death before or after commitment closes owned signing and admission resources without claiming revocation of executed work.
```python
assert authority.checks["root_sender_subject_uid_accepted"]
assert scope.checks["copied_descriptor_does_not_enroll_sibling"]
assert scope.checks["committed_result_never_becomes_not_started"]
```

- [ ] **Step 2: Run the named unit and guest suites.** Run `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_authority.py tests/test_privilege_scope.py`. Run failing `SUITE=authority` and `SUITE=scope` guest checks. They must fail without reaching any host authority.
- [ ] **Step 3: Implement root-controlled native process preparation.** Give stock pkexec a protected, owned unprivileged parent outside every desktop/logind session. Register the agent for that parent.

  Before approval, require an absolute resolved executable. Check requester write access to the file and every path component, including ownership, groups and ACL effects. Hold its file identity and revalidate that identity and path admission immediately before launch.

  Keep immutable argv in root-controlled storage and hold process identities through launch. Enter `/` and pass `--keep-cwd` to stock pkexec. Unsupported invocation forms refuse before PIN entry.

  Disable the internal agent. Match polkitd’s bus owner, action, caller and subject PIDs, cookie, offered identity and owned job. Never expect full argv from callback details.

  Use a root-owned nondelegated cgroup for unprivileged requester scopes, distinct from authorization parents. Classify every message using kernel sender credentials and live process/cgroup identity.

  Persist commitment before barrier release with fsync and atomic outcome updates. Never mark committed or unknown work `not-started`. Protect and transfer the authentication lock with exact descriptor ownership.

  A failed invariant stops the native milestone.
- [ ] **Step 4: Verify the proof.** Require all authority/scope/outcome checks plus `make gate-privilege`. Test crash before and after durable commitment, after exec and before result delivery. Test both implicit and callback paths. No post-commit cancellation may promise nonexecution. Do not replace a failing proof with a passwordless rule, PAM change, root SSH change or callback forgery.
- [ ] **Step 5: Commit the proven primitives.** Use `feat: prove owned privilege launch and scoped outcomes`.

### Task 4: Prove canonical invocation signing and PIN/touch flags

**Files:** Create `privilege/protocol-v1.json`, `privilege/native/protocol.hpp`, `protocol.cpp`, `privilege/crypto/upstream.lock`, `privilege/crypto/build.sh`, `privilege/crypto/approval-helper.patch`, `lib/privilege_protocol.py`, `tests/fixtures/privilege/`, `tests/test_privilege_protocol.py`, `tests/test_privilege_crypto.py` and `tests/native/privilege/protocol_test.cpp`.

**Interfaces:** Produce C++ `encode_challenge(const Challenge&) -> Result<Bytes>`, `decode_challenge(ByteView) -> Result<Challenge>`, and Python `encode_challenge(challenge: Challenge) -> bytes`, `decode_challenge(data: bytes) -> Challenge`.

Produce `privilege-sign`, `privilege-verify` and `privilege-broker-sign`, each with `--capabilities` and a manifest-bound protocol version.

`privilege-verify --role approval` checks the SK application and key, plus UP and UV, for the approval namespace. `privilege-verify --role broker --purpose challenge|origin|route` verifies software broker signatures against the enrolled role/key and the corresponding exact namespace. No UP/UV policy applies to those software roles.

Both modes are offline. Expose Python `verify_broker_record(record: bytes, signature: bytes, key: PublicKey, purpose: BrokerPurpose) -> VerifiedBrokerRecord` by invoking that pinned native helper. Python implements no cryptography.

Signer input is a bounded frame plus a separate one-use PIN descriptor. Verifier inputs are public key, complete message and signature. The verifier produces verified key/application/UP/UV, never a caller-supplied success flag.

- [ ] **Step 1: Write failing golden-vector and provider-fixture tests.** Assert identical C++/Python canonical bytes and every required signed field. Reject missing/duplicate/extra fields, trailing bytes, NUL, bad bounds, wrong purpose, software approval keys, modified argv/route/expiry, wrong application and every UP/UV combination except both. Test valid challenge/origin/route software signatures and reject broker↔approval, challenge↔origin↔route, wrong enrolled broker role/key and malformed helper-result substitutions. Include valid UTF-8 whose pkexec shortened string splits a code point, and require refusal before any PIN request.
```python
assert decode_challenge(encode_challenge(challenge)) == challenge
assert crypto.checks["only_up_and_uv_together_accepted"]
assert crypto.checks["invalid_shortened_utf8_before_pin"]
```

- [ ] **Step 2: Run the protocol and crypto tests.** Run `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_protocol.py tests/test_privilege_crypto.py`. The crypto lab suite uses only fake keys/provider fixtures and must initially fail.
- [ ] **Step 3: Implement the bounded codec and independent native helpers.** Reuse the authenticated OpenSSH 10.6p1 source pin and build-verification pattern, with a separate recipe, namespace and binaries. Do not alter the SSH destination signer.

  The approval signer requires UP and UV in memory regardless of handle-file flags. It opens only the selected handle after admission and allows one signature.

  The verifier is offline and must have no authenticator-opening path. The broker signer accepts only its software identity role. Compile dummy providers into proof artifacts only; production manifests and install validation reject them.

  Render accepted argv as numbered reversible byte strings. Validate every stock pkexec D-Bus string before requesting PIN.
- [ ] **Step 4: Verify both builds.** Run protocol/unit gates, fake-provider `SUITE=crypto`, production `--capabilities`/artifact validation and native negative tests. Verify actual cryptographic UP/UV details rather than parsing debug output or trusting plain `ssh-keygen -Y verify` success. The coordinator performs the combined milestone below after the parallel tasks finish; passing crypto alone is not permission to start Task 5.
- [ ] **Step 5: Commit the isolated crypto deliverable.** Use `feat: prove invocation-bound privilege signatures`.

## Native proof milestone

- [ ] Run `OMARCHY_PRIVILEGE_LAB=1 make test-privilege-native SUITE=proof` after Tasks 1–4. Combine the actual stock authority/profile, owned launcher, fake-key cryptographic verifier and minimal fixture seat/queue controllers. Test simultaneous reverse requests, seat/controller death and resource cleanup with real native components, before production implementation. Require every native-proof condition in the spec. On any failure, stop and report the exact condition; do not start Task 5 or substitute a weaker authority path.

### Task 5: Implement the root broker and enrolled routes

**Files:** Create `privilege/native/broker.hpp`, `broker.cpp`, `broker_main.cpp`, `privilege/root-policy-v1.json`, `tests/native/privilege/broker_test.cpp` and `tests/test_privilege_broker.py`. Modify the native CMake targets to use the proven components.

**Interfaces:** Produce `Broker.handle(const KernelPeer&, const Request&) -> Result<Response>`, `prepare(const RunRequest&) -> Result<Challenge>`, `approve(const Approval&) -> Result<ExecutionResult>`, `close_route(RouteId) -> Result<void>` and `status(RequestId) -> Result<ExecutionResult>`. RPC operations are `open`, `launch`, `classify`, `prepare`, `approve`, `cancel`, `list`, `status` and `close`. Declare `RunRequest`, `Request` and `Response` in `broker.hpp`; use a closed operation enum and typed payload alternatives, not arbitrary method names. Root enrollment binds caller UID, seat/requester/target broker pins, selected SK keys, permitted identities, profile and limits.

- [ ] **Step 1: Write failing broker tests.** Cover duplicate root-policy fields, writable or symlinked inputs, all four routes and either fixture key, three-machine origin attestation, unsupported target, caller spoofing, replay, duplicate request IDs, stale profile/boot, saturation, expiry and replacement. Assert that every implicit-authorized job still requires a fresh signature and atomically consumed nonce.
```python
assert broker.checks["implicit_auth_still_requires_fresh_signature"]
assert broker.checks["replayed_nonce_cannot_execute"]
assert broker.checks["status_does_not_resubmit"]
```

- [ ] **Step 2: Run the broker tests.** Run `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_broker.py` and the native broker CTest target; record missing-server/admission failures.
- [ ] **Step 3: Implement the root-owned RPC service.** Check root policy and source ownership at startup, then use Task 2 profile identity and Task 3 kernel caller classification. Hold a root-only process lock on the outcome directory for the broker lifetime; refuse a second writer. Before issuing a challenge, atomically reserve and durably record an outcome slot. Count reservations against the cap. Refuse before PIN entry if no slot remains. Keep the reservation through commitment and terminal recording. Once a request ID is exposed, release its slot only after retained-record expiry. A failed preparation may release a slot earlier only if no ID or challenge was exposed and nonexecution is confirmed. Sign challenges with the target broker identity. Verify onward attestations against the enrolled requester key/role and include them in the target challenge. Consume a nonce once after complete signature/route validation, before the target turn. Recheck policy/route/deadline before commitment and agent response. Persist only bounded audit/outcome metadata; never PINs, cookies, signatures or full argv in audit records. Keep terminal status, including `not-started`, for 30 days after recording the outcome. Keep committed-only status for 30 days after commitment when no child survives a crash. A live child keeps its slot until it ends. Store boot identity, monotonic time, wall-clock time and checked per-record wall-clock expiry; use monotonic time in one boot. Across boots, prune only after the system clock reports synchronization and current wall time reaches that record’s 30-day expiry without moving behind the latest durable wall time. On restart, settle each exposed prepared child before new admission: prove the barrier was never released to record `not-started`, or retain `unknown` for 30 days from preparation once no child can still execute. Uncertain time, record integrity or child liveness prevents pruning and consumes capacity. Prune verified expired records at startup and before admission. Keep ordinary program output separate and bounded; disconnect must not trigger automatic execution retry.
- [ ] **Step 4: Verify the broker with the isolated authority.** Run all broker tests and `SUITE=broker`. Assert wrong policy/authority instance, unavailable profile and corrupted journal all fail closed. After crash, preserve committed results and scoped refusal records while invalidating pending nonces/routes. Test both 30-day expiry clocks, a reboot with wall-clock rollback or uncertainty, two competing broker writers, an exposed prepared crash with proved nonexecution, an uncertain prepared crash, capacity recovery after each safe expiry, and a command alive beyond 30 days. Test atomic concurrent reservations at capacity, durable reservation before commitment, cap refusal before PIN entry, and that an expired or lost result remains unknown. A status query must never execute the job.
- [ ] **Step 5: Commit the root service.** Use `feat: add enrolled remote privilege broker`.

### Task 6: Implement the CLI, transport, seat controller and wrapper routing

**Files:** Create `bin/privilege-seat`, `lib/privilege_cli.py`, `lib/privilege_transport.py`, `lib/privilege_seat.py`, `lib/privilege_pin.py`, `lib/privilege_client.py`, `tests/test_privilege_cli.py`, `tests/test_privilege_transport.py`, `tests/test_privilege_seat.py` and `tests/test_privilege_pin.py`. Modify `bin/pkexec-queued`, `pyproject.toml` and `tests/test-pkexec-queued.sh`.

**Interfaces:** Produce Python `main(argv: Sequence[str] | None = None) -> int`, `BrokerClient.request(message: Request) -> Response`, `SeatController.run(challenge: Challenge) -> Approval`, `PrivilegePinHandoff.offer(pin: bytearray) -> None`, `claim(peer: KernelPeer) -> bytearray` and `cancel() -> None`. Use Task 4 Python dataclasses mirroring the canonical wire schema; represent kernel-peer identities only in the native/local-authenticated interface. `Sequence` comes from `collections.abc`. Wrapper classification returns `local`, `remote` or `refuse`; unknown classification is never local.

- [ ] **Step 1: Write failing CLI/transport/seat tests.** Cover every spec CLI example, `launch` on the requester, `run --to` inside scope, no attachment of existing agents, separate cold SSH authentication, never-installed/explicitly-disabled local behavior, unavailable enabled broker, malformed enablement state, failed rollback without local fallback, maximum-size context inspection, selected-key movement via explicit replacement, and forwarded requests without general agent forwarding. Require the complete verified context before PIN. Cover lock/unknown-lock denial, expiry using local monotonic time, one-use PIN claims, cancellation cleanup, and stale helper/PID/role rejection.
```python
assert seat.checks["signer_turn_released_before_target_turn"]
assert seat.checks["unknown_scope_never_uses_local_fallback"]
assert seat.checks["one_pin_claim_one_signature"]
```

- [ ] **Step 2: Run those tests plus wrapper tests.** Run `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_cli.py tests/test_privilege_transport.py tests/test_privilege_seat.py tests/test_privilege_pin.py` and `make test-shell`; expect the new cases to fail.
- [ ] **Step 3: Implement the unprivileged clients.** Use private pinned SSH channels to root-owned broker RPC through local authenticated helpers. Do not forward an agent or trust relayed labels. Pinned root broker signatures authenticate origin and target through user relays.

  The seat takes an existing `pkexec`-kind turn. It checks lock/pending authentication and the exact UI capability, then gives one-use PIN data only to its own verified signing child. Reuse the old handoff’s bounded state and wipe principles, not its SSH peer checks.

  Release signing helpers and the seat turn before target authentication. Read and validate the root-owned installation/mode state, then classify enabled scopes before acquiring the ordinary local turn. Remote refusal bypasses every legacy fallback.

  Keep local behavior unchanged for a never-installed or fully closed explicitly disabled feature, or when the live broker confirms an unscoped caller. Missing enabled infrastructure is refusal, not local routing.

  Route full verified context through a request-bound channel independently of the bounded queue summary, with per-request cleanup and no inspection token for another job. Return request ID and authenticated execution state separately from command status, with no automatic retries.
- [ ] **Step 4: Verify queue and failure integration.** Run Python and shell gates, and `SUITE=seat`. Prove interleaving with ordinary SSH and local pkexec, simultaneous reverse routes, descriptor closure and sibling theft, transport death before/after commitment, unknown outcomes and exact-request cleanup. No test may open a real key or target authority.
- [ ] **Step 5: Commit the client integration.** Use `feat: route scoped privilege requests to the approval seat`.

### Task 7: Add the shared-layout remote privilege popup

The seat broker must own the PIN reply endpoint before this task enables input.

Add a separate signed, one-use UI admission record. It binds the canonical card, verified target challenge, requester proof, root reply endpoint, receiver UID/PID/start, seat, and key.

It has an admission-open deadline of at most two seconds and a separate reply deadline. Capture the seat’s local receipt time before verifying the target challenge. Cap reply time by receipt plus the target’s signed remaining duration and by a configurable seat limit. A slow verifier cannot restart that duration.

The root endpoint stays live to the reply deadline unless cancelled or claimed once. The target independently enforces its own deadline. Never compare host monotonic readings.

Shell IPC accepts only the raw signed envelope. A fixed installed verifier checks the enrolled seat-broker signature and every bound field before showing PIN input. A caller-supplied `ready` value is ignored.

The installed reply helper checks the root endpoint’s peer identity before sending a PIN. The broker accepts one reply, consumes the nonce, and gives the PIN only to its own one-use signer. A user-owned popup adapter must never receive the PIN.

Preserve the inactive `ready: false` state until replay, forged-card, substituted-endpoint, lock, and expiry tests pass.

The seat broker’s local IPC operation is `admit_popup`. Its request contains the canonical target challenge, requester-origin proof, and route handle. It does not contain an authoritative card or reply address.

The broker verifies those inputs and the local seat. It creates its own one-request root reply listener, derives the versioned canonical card record, and returns the card, detached admission record, and signature. The signed admission identifies the listener and receiver.

A separate `cancel_popup` operation revokes that request. A later `claim_pin` arrives only over the root listener. It consumes the nonce once and passes a bounded mutable PIN buffer to the owned signer. The broker never sends that buffer back over `admit_popup`.

Install a root-owned verifier executable at `/usr/libexec/omarchy-privilege/privilege-popup-verify`. The QML shell starts that exact executable with no caller-selected arguments. It writes one bounded raw signed envelope to stdin and waits for exit zero plus one canonical normalized envelope on stdout.

Only that output may enter `TransportModel.transition`. A failure, extra output, or timeout closes the card. The verifier checks the enrolled broker pin, canonical card digest and signature, both signed deadlines, request binding, and root receiver UID/PID/start. It never accepts caller-provided `verified` or `ready` claims. The shell uses the verified reply deadline for its PIN countdown and submission gate, not the two-second admission-open deadline.

The shell’s IPC method may receive an envelope from any same-UID caller. Tests must inject forged JSON with both flags set and prove that no PIN field appears. They must also test verifier timeout, malformed output, and a substituted executable path.

Keep `/usr/libexec/omarchy-privilege/privilege-popup-reply` fixed and root-owned. It verifies the root listener’s live peer identity before sending one reply. The broker rechecks the nonce and deadline on receipt.

**Files:** Complete `ssh-askpass/privilege-plugin/shell.qml`, `ssh-askpass/privilege-plugin/TransportModel.js`, `ssh-askpass/privilege-plugin/PrivilegeModel.js`, `lib/privilege_popup_adapter.py`, `privilege/native/seat_popup_service.*`, the fixed root-owned verifier and reply helpers, `lib/privilege_install.py`, and their tests. Preserve the shared layout in `ssh-askpass/plugin/PrivilegeModel.js`, `ssh-askpass/plugin/PrivilegeCard.qml`, `ssh-askpass/plugin/shell.qml` and `ssh-askpass/plugin/AskpassModel.js`.

**Interfaces:** Produce `PrivilegeModel.validate(payload)`, `PrivilegeModel.rows(payload)` and `PrivilegeModel.afterSubmit(payload)`. The separate `privilege-seat` endpoint reports the exact shared-contract capability. Controller input comes only from a verified Task 4 challenge and its request-specific cleanup channel.

- [ ] **Step 1: Write failing model and UI wiring tests.** Require target/root heading, requester, seat, exact selected key, full reversible numbered argv, expiry and request ID in approval, PIN, touch, queue, cancellation and failure states. Require initially amber third accent, non-colour labels, bounded plain-text rendering and full inspection. Use a 16,384-byte rendered command to prove queue/wait inspection remains complete while the queue entry stays within its existing size limits. Escape/control rendering must never hide the actual argument boundaries. Reject missing/unknown context, stale capability, forged cleanup path and unsupported payload. Test card opening just before and after two seconds. Test PIN submission after opening but before reply expiry, slow verification consuming the target’s remaining time, and refusal after reply expiry. Preserve SSH `Submitted description` and version-3 capability exactly.
```javascript
assert.equal(capabilities.boundInvocation, true);
assert.equal(sshCapabilities.version, 3);
assert.equal(model.rows(verified).selectedKey, "0407");
```

- [ ] **Step 2: Run `node ssh-askpass/plugin/test-privilege-model.js` and `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_ui.py`.** Expect new card/endpoint assertions to fail.
- [ ] **Step 3: Implement the card using existing shell spacing and order.** Expose one combined PIN/approval action followed by touch. Keep local polkit and SSH accents and headings unchanged. Plain-text escape every byte/control; wrap or scroll without truncating the inspectable command. Distinguish immutable verified fields from transport labels. Preview mode stays clearly marked and accepts no input.
- [ ] **Step 4: Verify UI and controller compatibility.** Run `make test-js`, UI tests and software previews at narrow and normal widths. Check labels and scrolling visually. Do not restart the installed shell or perform real authentication; previews use an isolated request and software fixtures.
- [ ] **Step 5: Commit the popup.** Use `feat: add contextual remote root approval card`.

### Task 8: Package inactive releases and policy maintenance safely

**Files:** Create `lib/privilege_install.py`, `privilege/packaging/install-root.py`, `privilege/systemd/omarchy-privilege-broker.service`, `privilege/systemd/polkit-profile.conf.in`, `privilege/packaging/privilege-policy-maintenance.hook`, `tests/test_privilege_install.py` and `tests/test_privilege_maintenance.py`. Modify `install.py`, `lib/settings.py` and generated `InstallPaths.js` producers.

**Interfaces:** Produce `stage_privilege_bundle(paths: InstallPaths, bundle: Path) -> None`, explicit root commands `check`, `enroll`, `activate-profile`, `maintenance`, `disable` and `rollback`, and manifest version 1 binding all user/root/UI/crypto/profile protocols and hashes. Routine user installation cannot activate the root feature. Root lifecycle owns the installed marker and durable mode; crashes must preserve fail-closed enabled/maintenance state until explicit closure, including partial rollback.

- [ ] **Step 1: Write failing installer tests.** Reject proof providers, missing hashes, symlinks, writable root paths, mismatched protocols, unverified image, wrong broker pins and substituted selected keys. Preserve unrelated files and existing SSH masters. Require inactive staging to leave active source/release, system policies and services unchanged. Require rollback/maintenance to close scopes and settle authentication before removing snapshot binds or restoring the local path.
```python
assert install.checks["proof_provider_rejected"]
assert install.checks["inactive_stage_changes_no_live_state"]
assert install.checks["failed_update_keeps_remote_disabled"]
```

- [ ] **Step 2: Run `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_install.py tests/test_privilege_maintenance.py`.** Expect missing bundle/root lifecycle functions to fail.
- [ ] **Step 3: Implement validated staging and explicit root lifecycle.** Follow `stage_seat_bundle` integrity checks, but keep the new feature optional and independently versioned. Root executables and enrollment never point into a user checkout or release.

  Enroll software broker identities and the already trusted owner SK public keys through an existing trusted admin channel. Create no hardware credential.

  Guard stock-polkit service transitions with queue/session settlement. Package update hooks call maintenance before relevant policy, helper or authority writes.

  Keep maintenance refusal durable through failed upgrades and reboot. Make explicit disable or rollback close all scopes before writing `disabled`; remove installed markers last, never as early cleanup.

  Preserve polkit’s existing hardening. Use a separately proved command launch context rather than inheriting broker confinement into approved commands.
- [ ] **Step 4: Verify installation, update and rollback in the VM.** Run installer gates and `SUITE=install`. Stage → activate fixtures → update → fail/reboot → re-enroll → rollback. Confirm new local application actions are usable in maintenance, remote requests refuse until reactivation, local PAM recovery remains and original SSH configuration/checksums are unchanged.
- [ ] **Step 5: Commit the packaging.** Use `feat: stage remote privilege releases and controlled policy updates`.

### Task 9: Verify the complete build and prepare rollout evidence

**Files:** Create `tests/test_privilege_end_to_end.py`, `tests/privilege_route_lab.py` and `docs/runbooks/remote-privilege-rollout.md`. Modify feature documentation and machine acceptance records only with observed results.

**Interfaces:** Consume Tasks 1–8 unchanged. Produce an inactive, committed release, verified native manifests, a VM proof ledger, a pending physical acceptance matrix and a rollback-ready rollout procedure. Deployment is not an automatic continuation of this build task.

- [ ] **Step 1: Write end-to-end failure tests.** Cover all eight seat/key/target fixture combinations, laptop-seat/main-requester/basement-target, two distinct successful root invocations each requiring new approval, no second hardware request from a warm connection, and no signature reuse. Include wrong broker/key/identity/purpose, expired/replayed request, unsupported action, failed UI, queue saturation, old client/server, service death, authority replacement and updates launched from an approved command.
```python
assert end_to_end.checks["all_eight_fixture_combinations"]
assert end_to_end.checks["two_jobs_two_fresh_approvals"]
assert end_to_end.checks["unknown_outcome_never_auto_retried"]
```

- [ ] **Step 2: Run the failing end-to-end fixture suite.** Run `OMARCHY_PRIVILEGE_LAB=1 OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_end_to_end.py`. Fixture transports and SK providers must use only lab identities; no real host credentials or USB passthrough.
- [ ] **Step 3: Integrate only demonstrated gaps and write the rollout procedure.** State exact root/user artifacts, trusted pins, selected keys, per-machine capability preflight, quiet restart guard, maintenance transition, root SSH recovery and rollback order.

  Prove the existing trusted administration/recovery channel before snapshot activation. Policy maintenance cannot depend on opening a new managed approval route while those routes are disabled.

  Test and record locked-target eligibility for each execution target with an unlocked approval seat, without unlocking or restarting the target. Record routine tests separately from real hardware acceptance.

  Physical acceptance remains pending for each real combination until observed. Never infer it from the VM.
- [ ] **Step 4: Run final verification and independent review.** Run `make gate`, `make gate-privilege`, `make -j test`, all privilege guest suites and production artifact validation. Review the entire branch and fix every confirmed finding, including lows.

  Do not build from dirty tracked source. Finish verification and independent review before the final source commit in Step 5.

  Run docgraph once from the coordinator and distinguish pre-existing findings from new failures.
- [ ] **Step 5: Commit the tested deliverable and hand it over.** Use `feat: complete remote privilege build and rollout evidence`. Confirm the tracked tree is clean, then build the inactive user release through `install.py build` with the validated production bundle.

  Verify it identifies that exact commit and that active release/system checksums are unchanged. Report native proof, software coverage, inactive artifact hashes and pending physical checks.

  If verification finds a source defect, fix it in a new commit and rebuild rather than bypassing the clean-tree check. Wait for explicit rollout authorization before host root installation, service changes, shell restart or real key tests.
