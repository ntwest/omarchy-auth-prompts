<!-- docgraph: ignore -->
# Task 2 policy-profile report

Status: policy deliverable complete. The separate `crypto` guest fixture still needs its approved OpenSSH source staging before it can be dispatched.

## RED

- `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_policy_image.py` initially failed 6 tests. The reader rejected the unknown `policy` suite schema.
- `OMARCHY_PRIVILEGE_LAB=1 make test-privilege-native SUITE=policy` initially failed with `unsupported privilege lab suite: policy`.

## GREEN

- The guest reader now requires an exact policy check set, exact policy event, and distinct policy integrity evidence. The Python fixture tests do not count as native proof.
- `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_policy_image.py tests/test_privilege_lab.py` → `27 passed, 5 skipped`.
- `privilege/native/gate.sh all` → format passed; Clang strict build and `strict-tidy.yaml` passed; `3/3` CTests passed. The native gate is explicit: `./gate.sh format`, `./gate.sh lint`, `./gate.sh test`. Its lint step explicitly runs `run-clang-tidy -config-file .../strict-tidy.yaml -warnings-as-errors='*'` over policy and protocol sources. Resolver metadata reported `overrides=0`; its top-level `tidy=none` does not mean the nested native gate skipped tidy.
- `check_suppressions.sh --changed-since 07d51dc .` and `git diff --check` passed. No suppressions or overrides were added.

## Native guest evidence

The disposable guest used its trusted existing pacman keyring to install `fsverity-utils` and `squashfs-tools`; no host package was installed. The guest built a SquashFS policy image, enabled fs-verity with the measured 1,024-byte ext4 block size, and a write to that verity-protected image failed with `Operation not permitted`.

The successful boot restarted stock `polkit.service` with the eight private read-only binds. Its report records stock authority PID 638, a `/proc` start identity, D-Bus owner `:1.8`, and a measured mount namespace identity. It proves that a host-side `NO` rule cannot change the pending snapshot decision, that a later `NO` rule remains a denial, and that the action's `auth_admin` defaults remain intact. It enters disabled maintenance while an admitted five-second command is still running, waits for that command only after the transition, then installs and proves a new, distinct live-policy action. The real report parser accepted every fixed policy check and all evidence fields.

The policy report is at `.privilege-build/reports/policy.json`; its serial log is at `.privilege-build/serial/policy.log`. The disposable VM exited after the proof.
