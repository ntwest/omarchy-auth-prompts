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
