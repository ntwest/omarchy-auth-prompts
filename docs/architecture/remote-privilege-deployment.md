---
kind: architecture
status: active
owner: ntw
created: 2026-11-06
last_verified: 2026-11-13
---

# Four-machine installation and verified behavior

The latest installation is user release `fb7fe4a` with root controller `cf2c66b` on all four machines. The [November 13 rollout record](../proof/2026-11-13-unified-ssh-touch-rollout.md) owns its exact hashes, current policy generations and acceptance limits. The rest of this document preserves the November 7 checkpoint, including its uses of “current” and “now”.

Remote root approval is installed on four machines. Main has approved root commands on Legion and basement through the normal installed `privilege-seat` CLI with key 0407. On November 7, ordinary SSH from main also completed a laptop root `/usr/bin/true` request with exit zero, without manual route opening.

The [protocol architecture](remote-privilege.md) owns command authority and operating commands. The [UI architecture](authentication-ui.md) owns presentation. The [roadmap](../../plans/README.md) owns remaining delivery work.

## Installed topology

| CLI ID | Host | Root target | Approval seat | Latest live root check |
| --- | --- | --- | --- | --- |
| `main` | `omarchy-main` | Yes | Yes | Local `pkexec-queued /usr/bin/id -u` returned `0`. |
| `laptop` | `omarchy-legion-laptop` | Yes | Yes | Main approved remote `id -u`; output `0`, exit zero. |
| `basement` | `omarchy-basement`, SSH alias `office-tower-omarchy` | Yes | No | Main approved the normal CLI request; output `0`, exit zero. |
| `asus` | `omarchy-asus-l203m` | Yes | Yes | Installed and startup-checked; live root approval remains untested. |

Main now uses policy generation three after verified maintenance recovery. Legion remains at generation two; basement and Asus retain their last-verified generation-two installations. Enrollment contains twelve direct routes: four requester/target machines times three approval seats. Requester and target are the same machine within each route. Main can approve a basement command without becoming its original requester. This does not implement onward execution where requester and target differ.

Both owner keys, 0406 and 0407, are enrolled. These live root checks used key 0407 at main. Enrollment is not proof that all twelve routes or both physical keys have been exercised. Physical root approval from Legion and Asus remains open.

The root seat service runs on main, Legion and Asus. Its binary is installed but not started on basement. The three approval panels reported the complete version-three capability. A capability reply alone does not establish every cached local Polkit/SSH QML component was reloaded on basement or Asus.

## Current artifact identity

| Machine | User release | Release-manifest SHA-256 | Verification |
| --- | --- | --- | --- |
| Main | `29daf43` | `e31622b9f4a7680baec4bbc92cf45ec72ae9abd8cb96d20b080f416bd2977c92` | Activated and complete manifest verified; installed drift empty. |
| Legion | `7d3bdba` | `8344b6abc471298a786154d5f5077da986cc9847bf00162ec81e9cdaaf8627ed` | Activated and complete manifest verified; installed drift empty. |
| Basement and Asus | `20261107-ordinary-ssh-a754a36` | `ea292d34c580fbd0642ae426b73238038f94188cf8d49828c5309e8641b979a1` | Last verified before this repair; unchanged by it. |

Main's native seat service is `1233757988b4af4ba88ac55509dd830dbd2cbf483946c169dbf07a052f37c984`. Its sealed inbox helper is `efe59b3d5635fd32d84832e952ec9dfeaad457ceecbfba3e5fbeff85232111fb`. Both are loaded from the reviewed generation-binding repair. The lifecycle helper installed during recovery is `00932544ff24039d89f5a7dcd4f47686ba7032935ac0d2109f1d1ef6347ab72d`. Recovery also updated the maintenance-settle, quiescer, policy-image-preparer and package-hook artifacts. The root broker retained its earlier binary. This is not a whole-host root rebuild from `29daf43`.

Legion's unchanged native seat binary was rechecked as `b6c4ec6a2d99f8e1c3401dc830aa7cd3c0d17c3b763dfbff519b69cf11b84a83`, and its public enrollment reports generation two. Main's generation-three post-PIN cancellation and following approved request passed in one surviving ordinary SSH shell. See the [acceptance record](../proof/2026-11-07-ordinary-ssh-cancellation-acceptance.md) for limits and terminal markers.

Before this repair, all four user installations selected `20261107-ordinary-ssh-a754a36`, built from source `a754a366baf205a32f5b29ca245336c593006366`. Complete manifests were verified on all four machines after activation.

The preceding diagnostics release was `20261106-request-diagnostics-02785aa`, with manifest SHA-256 `a52c51ff3299ea773866a40ec64f451f6fec02f679d189770f16907987946ace`. Its complete manifests and isolated CLI imports were verified on all four machines.

The following artifact table is the pre-repair checkpoint, retained as history:

| Artifact | SHA-256 |
| --- | --- |
| User runtime module `privilege_scoped_relay.py` | `17c82a26ffc2624ad064673fb051cb22c3370761e2799a132fec130b21e6acd7` |
| Native seat approval service | `b6c4ec6a2d99f8e1c3401dc830aa7cd3c0d17c3b763dfbff519b69cf11b84a83` |
| Root lifecycle helper | `6e033c6ff28d7159d48da395932f57904893317bac2578b11d7458c5ff0ac30d` |

The preceding release was `20261106-turn-runtime-17c82a26ffc2`, with manifest SHA-256 `2e55cf937a216368292ca3cf183fe5736a0bc748ecadc096ef46c043345e7610`. It added the safe missing-directory fix after `20261106-four-host-34654e4de6c9`, with manifest SHA-256 `67899d7854cf1bba05be6653f9bf8fd94ef493279bab28e4f7c6884d28f3fcd4`.

The diagnostics release replaced six user modules and their bytecode, version, and digest metadata. It retained UI files, the native SEAT signer bundle, and root binaries.

Source checkpoints are `5a6349a` for the four-host feature, `98aa0ad` for native validation fixes, `02785aa` for request diagnostics and `679c7a2` for the ordinary-SSH candidate, and `a754a36` for the carrier identity fix. The rebuilt native validation fixes have not replaced the installed root binaries.

## Ordinary SSH candidate

Earlier release `20261106-ordinary-ssh-679c7a2` remains retained and inactive on all four machines. Its November 7 activation was rolled back after SSH login failed before any root request was submitted.

It was built from committed source `679c7a25d20a6e41e59393fd41682e80637f077c`. Its manifest SHA-256 is `893ca6ad0237ab4b0b9eba1c7fd987e66fd1d1dbdf3f987fc2d22c8a95ac2f01`.

Complete manifests and isolated SSH-module imports for that earlier candidate passed on every machine. The corrected release now selects the global SSH launcher on all four machines. UI files, the SEAT signer, and root binaries retain their existing bytes; no shell restart was required.

The first live failure came from host configuration that skips IdentityFile selection when an ordinary master already exists. The separate carrier could not reuse that master and offered no key.

The fix passes the identity path already selected from root enrollment into the local carrier. It does not change the session hint, checked privilege connection, or root approval authority. The fix passed the project gate, 18 scoped source tests, 31 combined source/packaging tests, and focused review.

For supported enrolled calls, the source launcher supplies a private reverse Unix control socket. The target keeps the ordinary login shell outside the approval scope. Each `pkexec-queued` request acquires its own existing checked route and transient scope.

Root-command stdin is closed; stdout and stderr remain separate. Terminal cleanup requires independently verified native status. Concurrent sessions wait for the same route rather than closing each other's scope.

Unsupported SSH forms pass to ordinary SSH before selecting remote handling. A present session hint selects the remote adapter. Failure after that selection refuses instead of invoking local Polkit.

This is a per-invocation convenience, not a mandatory policy for every SSH descendant. The [design](../specs/2026-11-06-ordinary-ssh-root-approval-design.md) and [implementation plan](../plans/2026-11-06-ordinary-ssh-entry-implementation.md) retain the supported forms and remaining acceptance cases.

The candidate passed the project lint/type gate, 4,474 Python tests with 171 skips, JavaScript, shell, and eighteen Qt checks. Focused Python and Bash reviews passed after fixes.

A real disposable OpenSSH server also passed reverse Unix forwarding and the bound control exchange with separate stdout/stderr. That test used software keys and fake route callbacks. It did not establish physical root approval.

One limitation remains: an already-blocking cold checked-connection/key dialog has no cancellation handle. If the ordinary SSH carrier disappears, that operation can continue until completion or its existing timeout.

If a cancelled cold open later succeeds, the frontend attempts to close only that fresh route. Failed cleanup remains unresolved. Once readiness may have reached the target, unresolved native work retains its bounded cleanup/status path. It is not eagerly closed or replayed.

On November 7, a separate explicit-CLI laptop `/usr/bin/true` demonstration first returned exit zero. After the carrier fix, ordinary `ssh ntw@omarchy-legion-laptop` with `pkexec-queued /usr/bin/true` also returned exit zero with approval on main and no manual route opening.

One SSH signing attempt failed with an incorrect-passphrase error. The owner requested one retry, which succeeded. The temporary route then closed and the authentication queue was empty. These are distinct requests, not replay of an uncertain command.

Repeated requests in a surviving shell, cancellation and the wider seat/key matrix remain unverified. Main had been locked during staging but was unlocked for these live tests.

## Request failure diagnostics

For uncertain direct/inbox dispatch, diagnostics retain a fixed stage label: `prepare`, `readiness`, `turn`, or `notification`. A validated request ID survives a later preparation failure when it was received. These diagnostics exclude raw exception text.

Other CLI error paths still use their existing error messages. Known native exit status and existing output diagnostics remain authoritative.

Interrupting the queued CLI returns exit 130 with a fixed warning that the outcome is unknown and the command must not be resubmitted. It includes the request ID only after receipt. Successful commands do not print receipt metadata into program output.

A barriered unit test covers two successive successful requests with distinct IDs. It establishes controller composition, not physical queue advancement on the four machines.

## Manual enrollment preserved existing history

The owner selected manual installation and rejected further upgrader or reinstall-tool development for this delivery. Main and Legion retained their broker identities. Native maintenance advanced their generations from one to two after confirming zero active committed jobs. No counter was reset.

One existing outcome-store file on main and sixteen on Legion were retained. Fifteen settled Legion authentication records from generation one were archived rather than rewritten into the new generation. Backups are under `/var/lib/omarchy-privilege-staging/manual-four-host-20261106/` on the affected machines.

Basement and Asus received distinct software broker identities. Existing hardware-key handles were reused; no new physical key enrollment was performed. Root SSH was used for authorized administration on remote machines. Root SSH on main remains disabled.

## Startup defects corrected during installation

Fresh enrollment can join a positive generation above one only with matching version-three public enrollment. Fresh-runtime and no-overwrite checks remain enforced.

Initial activation no longer tries to release masks belonging to a previous runtime. Restart and reactivation retain that check. Basement and Asus policy snapshots were measured after the required empty polkit directories existed; otherwise first namespace setup changed recorded absences into directories. Their generations stayed at two during startup recovery.

The seat service previously assumed all routes named one approval seat. It now identifies its local seat by proving the root-owned software key against enrollment, then filters seat admission, signing and inbox configuration to that seat. The target broker retains all twelve routes. Missing or ambiguous key binding refuses startup.

Basement's requester runtime directory was absent. Acquiring `/run/user/1000/omarchy-auth-prompts/pkexec.lock` therefore failed before main's approval queue could receive a request. This looked like a lost second card after SSH authentication. The runtime now creates the missing final directory with mode 0700, reopens it without following links, and retains exact owner and permission checks. It does not repair an unsafe existing directory.

Creating the directory allowed a diagnostic root request to return `0`. The final fresh test used ordinary installed `privilege-seat open` and `run`, reached main's active queue, returned `0` with exit zero, and ended with the route closed and the queue empty. Earlier failed or uncertain tests remain separate records and were not replayed.

## Acceptance and its limits

| Evidence | Established behavior | Limit |
| --- | --- | --- |
| November 4 main-seat/Legion-target physical tests | Repeated approvals, `id -u` output `0`, deliberate exit one, cancellation without output, close/reopen, busy restart refusal and approval after idle restart. | Key 0407 and that route only. A fresh local password dialog on Legion remains unchecked. |
| November 4 busy restart | One committed job produced `active_committed_jobs:1`, `restarted:false`, and restart exit one. The original sleep caller finished with zero. | Does not prove crash/reboot or general replacement acceptance. |
| November 6 main-seat/Legion-target test | Generation-two remote `id -u` returned `0`. | Does not repeat the full November 4 matrix. |
| November 6 main-seat/basement-target retry | Ordinary installed CLI, physical approval on main, output `0`, exit zero, route closed and queue empty. | Does not establish plain-SSH integration or other approval seats. |
| Installed directory regression on all four machines | The selected release creates an absent test directory with the required owner and modes. Each complete release manifest verified. | Uses a disposable directory; machines were not rebooted for this check. |
| Shared UI and delegated SSH | Main's requested local key-intended, password and fresh SSH `true` calls returned zero. Main-to-Legion and delegated Legion-to-main SSH `true` calls returned zero. | The first local call's authentication method was not separately confirmed. Remote Details fields were checked automatically, not captured in a final live expanded card. |

The diagnostics checkpoint passed the project lint/type gate and 4,440 Python tests with 171 skips, plus JavaScript, shell and eighteen Qt checks. Its scoped tests, host-independent lint/type backstop and focused review passed. The earlier lock-directory fix also passed all 42 scoped relay tests and installed checks on all four machines.

The full native source gate now passes formatting, strict build, all 199 clang-tidy translation units and 92 tests. Four older lifecycle/upgrade files needed behavior-preserving validation fixes; no suppression or gate weakening was added. These rebuilt bytes are not installed. The older five-guest proof and upgrade matrices belong to their frozen candidates, not to these installed bytes.

## Evidence

- Code: [directory acquisition](../../lib/privilege_scoped_relay.py), [requester runtime](../../lib/privilege_queued_runtime.py), [seat configuration](../../privilege/native/seat_service_configuration.cpp), [seat startup](../../privilege/native/seat_service_main.cpp), [enrollment renderer](../../lib/privilege_enrollment_builder.py), and [lifecycle helper](../../privilege/packaging/lifecycle.py).
- Tests: [relay regression](../../tests/test_privilege_scoped_relay.py), especially `test_turn_lock_creates_a_missing_final_runtime_directory`; [native seat configuration](../../tests/native/privilege/seat_service_configuration_test.cpp); [initial enrollment](../../tests/test_privilege_initial_enrollment.py); and [lifecycle executor](../../tests/test_privilege_lifecycle_executor.py).
- Artifacts: `.privilege-build/four-host-rollout-20261106/` in the source worktree retains public enrollment, artifact receipts, gate logs, runtime-fix manifests and diagnostic records. These ignored files are local evidence, not portable repository attachments.
- Historical evidence: [pre-consolidation state](../_archive/context/2026-11-06-remote-privilege-state.md) and the [bounded direct proof](../proof/2026-11-01-direct-queued-software-seat-proof.md).
- Verified: November 6, 2026, through recorded installed CLI calls, root journal inspection, release-manifest checks and installed directory tests. This documentation migration performs no new authentication or reboot.
