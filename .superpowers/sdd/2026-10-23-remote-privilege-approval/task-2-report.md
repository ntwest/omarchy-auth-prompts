<!-- docgraph: ignore -->
# Task 2 policy-profile report

Status: retracted pending native policy and authority repair. The earlier guest report did not prove every named case, and its profile API accepted caller-provided review and digest data. It is not completion evidence.

## RED

- `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_policy_image.py` initially failed 6 tests. The reader rejected the unknown `policy` suite schema.
- `OMARCHY_PRIVILEGE_LAB=1 make test-privilege-native SUITE=policy` initially failed with `unsupported privilege lab suite: policy`.

## Superseded results

- The parser schema and fixture tests only validate report shape. They do not prove policy behavior.
- The earlier native gate result covered an incomplete implementation. It does not validate the repaired profile or authority lifecycle.

## Superseded guest observations

The disposable guest used its trusted existing pacman keyring to install `fsverity-utils` and `squashfs-tools`; no host package was installed. It built a SquashFS policy image, enabled fs-verity with the measured 1,024-byte ext4 block size, and a write to that image failed with `Operation not permitted`.

The successful boot observed stock `polkit.service` with eight private read-only binds, PID 638, a `/proc` start identity, D-Bus owner `:1.8`, and a mount namespace identity. The runner emitted several policy checks without executing each adversarial case. Those observations therefore do not establish host-edit isolation, retained or dynamic policy refusal, mapping ambiguity, maintenance ordering, reboot behavior, or re-enablement safety.

The policy report is at `.privilege-build/reports/policy.json`; its serial log is at `.privilege-build/serial/policy.log`. They are retained as diagnostic evidence, not proof. The disposable VM exited.

## Repair in progress

The repaired native boundary derives the source-tree and image digests from actual files, measures kernel fs-verity, and requires a root-owned enrollment plus review artifact. It opens enrollment, review, image, and transition-helper inputs without following symlinks and pins their inodes. It refuses retained or dynamic rules and ambiguous mappings. Activation invokes the fixed helper with an empty environment and bounded arguments, then independently checks the stock authority's PID/start identity, mount namespace, eight read-only policy mounts, D-Bus owner, and D-Bus owner PID. Maintenance invokes the same fixed helper and requires a persistent disabled record with the snapshot authority removed. Fresh guest proof and the complete gates remain required.

## Repair checkpoint verification

Commit `18f1c50 fix: fail closed on unreviewed policy profiles` contains the repaired native policy and authority API, the `privilege_policy_suite` fixture executable, the native policy test, the policy profile, the scoped Python import repair, and this report's retraction. It does not contain the pending guest-runner changes.

- `make gate` → `All checks passed!` from Ruff, then `0 errors, 0 warnings, 0 notes` from basedpyright.
- `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_policy_image.py` → `6 passed in 0.02s`.
- `make gate-privilege` → `privilege/native/gate.sh all`; its strict build and clang-tidy step completed, then CTest reported `100% tests passed, 0 tests failed out of 3`. The tests were `privilege_types_test`, `privilege_policy_image_test`, and `privilege_protocol_test`.
- The resolved native gate was `./gate.sh format`, `./gate.sh lint`, and `./gate.sh test`. Resolver configuration was `gate=explicit tidy=shipped format=.clang-format std=23 exceptions=unknown overrides=0`. The nested lint command used `/home/ntw/.codex/plugins/cache/agent-plugins-local/writing-cpp/0.1.0+local.65f4a9fdaf870b4d/skills/writing-cpp/strict-tidy.yaml` with `-warnings-as-errors='*'`.
- `/home/ntw/.codex/plugins/cache/agent-plugins-local/writing-cpp/0.1.0+local.65f4a9fdaf870b4d/skills/writing-cpp/check_suppressions.sh --changed-since 07d51dc .` → exit 0 with no findings. `git diff --check` → exit 0. No suppressions or gate overrides were added.

These commands verify the source checkpoint. They do not replace the required real guest policy proof.

## Round 2 RED and source checkpoint

The first native guest activation reached `capture=ok` and then failed at `guest-run.sh` line 369 while running `privilege_policy_suite activate`. The serial log records the expected fs-verity corruption-write refusal and `OMARCHY_PRIVILEGE_LAB policy error line=369`. It did not retain the transition helper's log, so it is a failed diagnostic run, not a policy proof.

The round-two API rejects an enrollment mapping without `exec.argv1`, re-captures the complete enrolled source, image, fs-verity, and review state before activation, and rejects a changed manifest before the helper transition. It independently checks the stock authority executable, Arch package metadata for `polkit-127-3`, and every read-only policy mount's SquashFS loop backing file against the measured image. The guest fixture exposes `activate-forged` for the required live negative case and emits only bounded native errors such as `error=denied`.

- `make gate-privilege` → strict native build and strict tidy passed; CTest reported `100% tests passed, 0 tests failed out of 3`.
- `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_policy_image.py` → `6 passed in 0.02s`.
- `make gate` → Ruff `All checks passed!`; basedpyright `0 errors, 0 warnings, 0 notes`.
- `check_suppressions.sh --changed-since 18f1c50 .` did not reach a policy finding. It reported the unrelated Task 4 file `privilege/crypto/crypto_suite.sh:67: new blank line at EOF`. No policy suppression or override was added.

The required round-two guest positive run, blank-argv rejection, forged-manifest rejection, and complete asserted policy report remain pending.

## Round 3 native source checkpoint

The previous guest activation reached the helper and restarted stock polkit, then returned `error=denied`. The native D-Bus PID parser had rejected the terminal newline in the structured `busctl` reply. The repair accepts exactly one trailing newline before parsing the PID. This is a source diagnosis, not a replacement for the next guest observation.

Commit pending records the stronger active-instance provenance. Native verification now re-opens the root-owned image with `O_NOFOLLOW`, pins its device and inode, recomputes SHA-256 and kernel fs-verity, and compares all four values with the active instance. It checks `LOOP_GET_STATUS64` `lo_device` and `lo_inode` for every policy bind, then checks the loop backing path as a second identity check. Each mount must be a read-only SquashFS bind with the expected target and the corresponding image-root path, not merely a mount from the same device. The authority must have a non-host mount namespace, no shared or master propagation on those binds, and `PrivateMounts=yes` in the running `polkit.service` configuration.

The guest helper must now write this exact 13-line record: `version`, `profile`, `pid`, `start`, `mount_namespace`, `bus_owner`, `snapshot_sha256`, `snapshot_verity_sha256`, `snapshot_device`, `snapshot_inode`, `polkit_package`, `authority_executable`, and `snapshot_image`. The lab worker owns that helper and will stage it atomically with the new native suite. The required guest positive run and adversarial checks remain pending.

- RED: adding active image provenance to `AuthorityInstance` first made the strict native build fail because the fields did not exist. The failure named `policy_snapshot_verity_digest`, `policy_snapshot_device`, and `policy_snapshot_inode` as unknown designators in `tests/native/privilege/types_test.cpp`.
- GREEN: `privilege/native/gate.sh format` → exit 0.
- GREEN: `privilege/native/gate.sh lint` → strict C++23 build and all 7 strict clang-tidy invocations passed with `-warnings-as-errors='*'` and no suppressions.
- GREEN: `privilege/native/gate.sh test` → `100% tests passed, 0 tests failed out of 3`: `privilege_types_test`, `privilege_policy_image_test`, and `privilege_protocol_test`.
- GREEN: `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_policy_image.py` → `6 passed in 0.02s`.
- GREEN: `make gate-privilege` → native format, strict build, strict tidy, and the same 3 CTests passed.

The native gate remains `./gate.sh format`, `./gate.sh lint`, then `./gate.sh test`; its resolver configuration is `gate=explicit tidy=shipped format=.clang-format std=23 exceptions=unknown overrides=0`. The lint step uses the shipped strict configuration at `/home/ntw/.codex/plugins/cache/agent-plugins-local/writing-cpp/0.1.0+local.65f4a9fdaf870b4d/skills/writing-cpp/strict-tidy.yaml`. No configuration, warning suppression, or gate override changed. A final source-only commit follows; it remains explicitly incomplete until the lab worker records the real guest result.

## Final native and guest proof

The final disposable-guest run passed all 13 policy checks. It ran stock Polkit on kernel `7.2.9-arch1-1`; native verification observed D-Bus owner `:1.10`, Polkit PID `835`, start identity `0x2c0`, and a separate mount namespace. The generated `.privilege-build/reports/policy.json` records `passed: true`.

The proof captured all eight fixed policy roots, including an absent source as an empty SquashFS layer. It refused an escaping symlink, `_KEEP`, blank `argv1`, duplicate mapping, forged manifest, and capture held across maintenance. The stale-capture case ran the native `activate-stale` fixture, which entered maintenance, advanced the root-owned profile epoch, and emitted `stale_capture_refused=ok`; a new capture then activated normally. This proves that re-enablement needs a fresh capture, not merely reuse of the old manifest.

The active authority exposed every expected path as a read-only SquashFS bind with the corresponding image root, private propagation, and the measured loop-image identity. A host-side rule edit did not change the active authorization result. The retained local action remained visible, the denied action remained denied with `auth_admin`, and maintenance waited for authentication rather than the already-authorized five-second command. Maintenance removed the authority record, restarted stock Polkit with live policy, and admitted a newly added local action.

- RED: the native fixture initially refused valid records, service namespaces, and D-Bus replies. Each failure was a real guest observation. The fixes pinned persistent records with `O_NOFOLLOW` and inode checks, used an allowlisted pinned Procfs reader for Polkit identity, required `PrivateMounts=yes` plus `MountFlags=private`, bound each policy mount to the loop backing inode/device, and parsed stock typed D-Bus replies without `--plain`.
- GREEN: `OMARCHY_PRIVILEGE_LAB=1 privilege/lab/run.sh policy` → guest report `passed: true`, all 13 checks true.
- GREEN: `make gate-privilege` → strict C++23 build and all 7 shipped strict clang-tidy invocations passed; CTest reported `100% tests passed, 0 tests failed out of 3`.
- GREEN: `make gate` → Ruff `All checks passed!`; basedpyright `0 errors, 0 warnings, 0 notes`.
- GREEN: `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_lab.py tests/test_privilege_policy_image.py` → `35 passed, 5 skipped in 0.08s`.

No suppression, warning disablement, or gate override was added. The lab-specific command log and serial evidence are retained in `task-2-lab-report.md`; its guest helper and runner are owned by the lab worker. The initial result sections above remain as historical retractions, not current evidence.
