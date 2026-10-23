# Task 3 owned launcher checkpoint

The native launcher and polkit agent compile and pass the strict native gate. This is a source checkpoint for guest integration, not proof that stock pkexec or the authorization boundary works in the guest. No authority guest check has run yet.

## Owned source and interfaces

This checkpoint covers `privilege/native/launcher.hpp`, `launcher.cpp`, `polkit_agent.hpp`, `polkit_agent.cpp`, `privilege/lab/authority_suite.cpp`, `tests/native/privilege/launcher_test.cpp`, and `polkit_agent_test.cpp`. Scope, outcomes, CMake, gate integration, shared lab scripts, and Python tests belong to the other Task 3 lanes.

`Launcher::create` takes a captured authority instance, route, root-owned outcome store, administrator enrollment path, and optional pending approval timeout. The default timeout is 120 seconds; the configured value must be positive and no more than 600 seconds. `prepare_job(invocation, scope)` generates a fresh random invocation request ID for every call. Its overload accepts a trusted broker-issued invocation ID. `Scope.request_id` remains the persistent scope ID. `commit_job`, `cancel_job`, and `query_outcome` use the invocation ID. The coordinator records a durable commitment before releasing the child's startup barrier. The job retains its original target-local deadline; the receipt must match it exactly.

The receipt constructor is private. The lab-only `GuestApprovalVerifier` can mint a receipt for the isolated guest fixture. Production receipt construction awaits the offline verifier integration. The agent selects an administrator identity from the intersection of polkit's offered identities and a root-owned enrollment file. It does not assume administrator UID 0. The Response2 sender is root, while its UID argument is the owned authorization parent's UID 1000.

## Tests written and native gate

The focused tests first failed for missing launcher and agent headers, then for missing executable admission and deadline functions. Those tests now pass. They cover invocation forms, executable identity and path admission, matching callback inputs, deadline derivation at uptime beyond 600 seconds, shorter route expiry, configurable timeout, and invalid timeout limits. These tests do not exercise the real guest polkit process.

`make gate-privilege` exited 0: project format, strict native build, clang-tidy on 18 translation units, and CTest 7/7 passed. Scoped clang-tidy on the five owned C++ translation units exited 0. `check_suppressions.sh --changed-since 66b6bbf .` and `git diff --check` exited 0. The baseline full Python suite was run by the root session before this lane; this lane did not repeat it.

## Guest assertions present in the authority suite

The guarded `privilege_authority_suite run <image> <enrollment> <review> <administrator-enrollment>` command contains these 14 assertions. Each emits `OMARCHY_PRIVILEGE_LAB <name> passed` only after its condition evaluates true. They are implemented in source but **none has passed in a guest**:

| Check | Observed condition when run |
| --- | --- |
| `root_sender_subject_uid_accepted` | The owned agent reports a successful authorization for the root sender and UID 1000 subject. |
| `real_uid_and_environment` | The root command records UID/EUID 0, an empty inherited environment, and null stdin. |
| `command_cwd_is_root` | The root command records `/` as its working directory. |
| `fd9_released_at_command_start` | The root command sees FD 9 closed. |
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

The suite has a `PrivilegeLab` DMI and guest marker guard. It uses real `launch_scope`, a real owned authorization parent, stock pkexec, and a root-command observation file. The guest fixture must supply the installed marker, enabled mode, root-owned scope storage and cgroup, broker socket, policy image, enrollment files, and UID 1000. The fixture must call `run` inside the owned guest and parse only actual emitted lines.

## Missing proof and next work

The authority suite still needs observed checks for a non-root polkit sender, UID-0 Response2 argument, cross-job cookie, agent death with no fallback, native denial, implicit authorization requiring a receipt, ptrace and memory-write attempts, and PID reuse. It also needs the cancellation, seat-lock, disconnect, expiry, commitment crash, seat-death, and simultaneous reverse-route race proofs against the real startup barrier. The scope and durable-outcome lanes own their separate caller and store checks; their unit passes do not establish these launcher races.

The guest must verify that FD 9 remains inherited through stock pkexec and is closed at the root command; native compilation cannot establish this. Guest results must also check the offered non-root administrator identity path and the refusal path. Any failure requires a code change and a new guest run. Production hardware approval remains pending the offline verifier and later broker integration.

No host root command, host polkit request, physical device, or VM lifecycle action was performed by this lane. Independent C++ and prose review have not run: the parent assigned this lane to checkpoint and free its worker slot before dispatching the guest integration lane. The report is internally checked for the distinction between source assertions and guest evidence; no external review pass is claimed.
