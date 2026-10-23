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
