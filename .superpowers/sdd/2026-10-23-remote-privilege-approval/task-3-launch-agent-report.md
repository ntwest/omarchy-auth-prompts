# Task 3 owned launcher checkpoint

The launcher, native offline verifier, and polkit agent compile and pass their scoped strict checks. This is a source checkpoint for one real guest request, not proof that stock pkexec or the authorization boundary works in the guest. No authority guest check has run yet.

## Owned source and interfaces

This checkpoint covers `privilege/native/launcher.hpp`, `launcher.cpp`, `offline_verifier.cpp`, `polkit_agent.hpp`, `polkit_agent.cpp`, `privilege/lab/authority_suite.cpp`, `tests/native/privilege/launcher_test.cpp`, and `polkit_agent_test.cpp`. It also adds the verifier source and protocol link to native CMake and the strict gate. Scope, outcomes, shared lab scripts, and Python tests belong to the other Task 3 lanes.

`Launcher::create` takes a captured authority instance, route, root-owned outcome store, administrator enrollment path, and optional pending approval timeout. The default timeout is 120 seconds; the configured value must be positive and no more than 600 seconds. `prepare_job(invocation, scope)` generates a fresh random invocation request ID for every call. Its overload accepts a trusted broker-issued invocation ID. `Scope.request_id` remains the persistent scope ID. `commit_job`, `cancel_job`, and `query_outcome` use the invocation ID. The coordinator records a durable commitment before releasing the child's startup barrier. The job retains its original target-local deadline; the receipt must match it exactly.

The receipt constructor is private. The former public guest verifier friend is gone. `OfflineApprovalVerifier::verify` calls the fixed root-owned `/usr/libexec/omarchy-privilege/privilege-verify` in the approval role. The helper validates a real SSHSIG under the approval namespace, the enrolled `ssh:ntw` SK public key, and UP plus UV; native code compares the helper's exact echoed key and frame. The receipt carries that signed frame. `commit_job` compares it with the immutable challenge held for the prepared job, along with its request ID, nonce, route, profile, key, invocation, and original target-local deadline. The guest uses a separate proof signer to create real fake-provider signatures; the production verifier path remains the same. The agent selects an administrator identity from the intersection of polkit's offered identities and a root-owned enrollment file. It does not assume administrator UID 0. The Response2 sender is root, while its UID argument is the owned authorization parent's UID 1000.

`Launcher::attach_authentication_turn` consumes exactly one descriptor from a `KernelPeer` created by `recvmsg` with kernel credentials and pidfd. It requires UID 1000, a live sender, the exact user queue file inode, secure ownership and path modes, and an exclusive flock held by that transferred open file description. The held turn becomes FD 9 in stock pkexec. A separate root shared maintenance lease becomes FD 10. Root and sender copies close after transfer; pkexec's command exec must close both. The one-request guest fixture starts an independent UID 1000 flock contender and checks that it remains blocked through Response2, then acquires the turn before the root command ends.

The next source fix requires `classify_caller` to find the kernel-pinned sender in an active remote scope with the prepared job's exact route and cgroup inode before taking its descriptor. The job's root-owned record supplies the comparison values. The fixture now runs a UID 1000 turn sender inside that scope through `scope-turn-holder`, and first checks that an unrelated UID 1000 sender is denied while its transferred descriptor remains unconsumed. The two senders use the same target queue path, so UID and queue-file checks alone cannot satisfy this assertion. The verifier's local descriptor wrapper explicitly deletes copy and move operations.

The authority-one VM reached the native suite at commit `bcc34dd` but it returned nonzero before any authority marker, with an empty native log. The native stage is therefore unproven. Source inspection found four binary values put into protocol fields that require nonempty NUL-free bytes: the raw SSH public key blob in `selected_key`, raw stat fields in executable `file_identity`, raw administrator UID words in `administrator_policy.digest`, and the raw boot SHA256 digest in `broker_boot_identity`. The new source computes the canonical OpenSSH `SHA256:` fingerprint from the raw public key blob with OpenSSL EVP, encodes each stat value as fixed-width lowercase hex, encodes the enrolled administrator UID list as decimal text, and encodes the trusted raw boot digest as lowercase hex only when constructing the signed Challenge. The offline verifier recomputes the fingerprint from the separately supplied enrolled raw blob, compares it to the signed route and challenge, and still sends the raw blob to the Task 4 helper for exact verification. It does not relax protocol field validation. The guest suite now prints bounded stage names and numeric error codes at its former silent early returns; these contain no key, signature, or command arguments.

## Tests written and native gate

The focused tests first failed for missing launcher and agent headers, then for missing executable admission and deadline functions. The second checkpoint added a RED compile test for the native offline verifier, followed by a GREEN strict build. These tests now pass. They cover invocation forms, executable identity and path admission, matching callback inputs, deadline derivation at uptime beyond 600 seconds, shorter route expiry, configurable timeout, invalid timeout limits, and refusal of an unsigned approval. They do not exercise the real guest polkit process.

The first checkpoint's `make gate-privilege` exited 0. At this checkpoint, the full gate built and formatted A's changes but failed clang-tidy in concurrent B edits to `scope.cpp` and `scope_suite.cpp`; B owns and is resolving those diagnostics. A-scoped clang-tidy on six translation units, strict native build, CTest 7/7, `check_suppressions.sh --changed-since 66b6bbf .`, and `git diff --check` exited 0. The baseline full Python suite was run by the root session before this lane; this lane did not repeat it.

For the scope-bound sender fix, explicit project style clang-format, strict native build of `privilege_authority_suite` and `privilege_launcher_test`, clang-tidy on `launcher.cpp`, `offline_verifier.cpp`, and `authority_suite.cpp`, CTest 7/7, suppression check since `58bc6d0`, and `git diff --check` exited 0. The guest-only rejection assertion cannot be executed on the host, so there is no guest RED or GREEN result yet. It is a new source assertion awaiting C's authority-one VM run.

For the later wire-field fix, a host test using a synthetic NUL-bearing `sk-ssh-ed25519@openssh.com` blob first failed at link time for the absent fingerprint function. Its expected canonical fingerprint is `SHA256:c5xuPELJWLQ3sbrgTGLFLQ+mbZGgomY1mIIGeeSax78`. A second host test failed RED because the measured executable identity contained NUL and could not encode in a Challenge. A third failed at link time for the absent canonical boot identity function. All now pass locally. The current authority-one source and guest fixture still require a fresh guest run before any marker can be claimed.

The wire-field checkpoint passed the explicit project clang-format check, strict native build, clang-tidy with warnings as errors on the four changed translation units, CTest 7/7, suppression check since `bcc34dd`, and `git diff --check`. The authority suite binary SHA256 is `8eab3de016c4044c15db47d9eca349a7b03cc954a9b28466ba23a85386060f12`; it links `libcrypto.so.3`. The five-input `run-one` CLI and six expected authority markers remain unchanged.

## Guest assertions present in the authority suite

The guarded `privilege_authority_suite run-one <image> <enrollment> <review> <administrator-enrollment> <public-key-blob-file>` command runs the first six assertions in the table. `run` with the same five inputs continues through all 16. Each emits `OMARCHY_PRIVILEGE_LAB <name> passed` only after its condition evaluates true. They are implemented in source but **none has passed in a guest**:

| Check | Observed condition when run |
| --- | --- |
| `unrelated_turn_sender_rejected` | An unrelated UID 1000 process sends a locked target turn by kernel credential and pidfd; attachment refuses it and leaves the transferred descriptor in the peer. |
| `root_sender_subject_uid_accepted` | The owned agent reports a successful authorization for the root sender and UID 1000 subject. |
| `real_uid_and_environment` | The root command records UID/EUID 0, an empty inherited environment, and null stdin. |
| `command_cwd_is_root` | The root command records `/` as its working directory. |
| `fd9_released_at_command_start` | The root command sees the target turn on FD 9 and maintenance lease on FD 10 closed. |
| `target_turn_blocks_then_releases_during_command` | A separate UID 1000 flock contender was blocked before pkexec, acquires after the agent's Response2 timestamp, and acquires before the root command ends. |
| `two_jobs_one_scope_fresh_ids` | A second job in one scope receives a different request ID. |
| `old_receipt_refused_for_new_job` | The previous job's receipt cannot start the second job. |
| `second_fresh_approval_required` | A third job succeeds with its own fresh receipt. |
| `disallowed_identity_rejected` | A separate launcher with a disallowed enrollment refuses authorization and does not start the command. |
| `relative_path_refused` | Preparation rejects a relative executable path. |
| `unsupported_form_refused` | Preparation rejects a non-root working directory. |
| `writable_executable_refused` | Admission rejects a writable executable. |
| `writable_ancestor_refused` | Admission rejects a writable path ancestor. |
| `invalid_permissions_refused` | Admission rejects an executable without execute permission. |
| `executable_replacement_refused` | Replacing the executable after preparation prevents commitment and command execution. |

The suite has a `PrivilegeLab` DMI and guest marker guard. It uses real `launch_scope`, a real owned authorization parent, stock pkexec, and a root-command observation file. The guest fixture must supply the installed marker, enabled mode, root-owned scope storage and cgroup, broker socket, policy image, enrollment files, UID 1000, the user runtime queue directory, and a guest-generated proof SK key. It must stage the production verifier at the fixed path, a guest-only signer at `/usr/local/libexec/omarchy-privilege-lab-sign`, and the binary public key blob as the fifth input. The signer reads the exact Challenge frame on stdin and writes raw SSHSIG bytes to stdout. The guest fixture must call `run-one` first and parse only actual emitted lines.

## Missing proof and next work

The authority suite still needs observed checks for a non-root polkit sender, UID-0 Response2 argument, cross-job cookie, agent death with no fallback, native denial, implicit authorization requiring a receipt, ptrace and memory-write attempts, and PID reuse. It also needs the cancellation, seat-lock, disconnect, expiry, commitment crash, seat-death, and simultaneous reverse-route race proofs against the real startup barrier. The scope and durable-outcome lanes own their separate caller and store checks; their unit passes do not establish these launcher races.

The guest must verify that both locks remain inherited through stock pkexec and close at the root command; native compilation cannot establish this. Guest results must also check the offered non-root administrator identity path and the refusal path. Any failure requires a code change and a new guest run. Production use still needs Task 5's trusted broker and seat adapters to supply the full enrolled key and signed challenge; this checkpoint only supplies the cryptographic receipt boundary.

No host root command, host polkit request, physical device, or VM lifecycle action was performed by this lane. Independent C++ and prose review have not run: the parent assigned this lane to checkpoint and free its worker slot before dispatching the guest integration lane. The report is internally checked for the distinction between source assertions and guest evidence; no external review pass is claimed.
