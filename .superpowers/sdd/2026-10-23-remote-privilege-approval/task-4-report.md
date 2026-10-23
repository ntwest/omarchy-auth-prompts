# Task 4 report

The protocol, native verifier, and signer helper passed focused checks. The protocol began RED with a missing module and schema, then finished GREEN with 22 focused Python tests. The real fake-provider matrix accepts only UP plus UV and refuses UP-only, UV-only, neither, and a wrong namespace. It also proves `privilege-sign` consumes admission and PIN descriptors before one signed bounded frame is verified offline. The broker signer proves challenge, origin, and route separately and refuses a wrong purpose, key, or approval role.

Commands passed:

```text
OMARCHY_AUTH_PROMPTS_TEST=1 OMARCHY_PRIVILEGE_CRYPTO_PROOF=.privilege-build/crypto/proof7 uv run pytest -q tests/test_privilege_protocol.py tests/test_privilege_crypto.py
uvx ruff check lib/privilege_protocol.py tests/test_privilege_protocol.py tests/test_privilege_crypto.py
uvx basedpyright lib/privilege_protocol.py tests/test_privilege_protocol.py tests/test_privilege_crypto.py
privilege/native/gate.sh all
```

The C++ gate was explicit: `./gate.sh format`, `./gate.sh lint`, and `./gate.sh test`; config was `gate=explicit tidy=shipped format=.clang-format std=23 exceptions=unknown overrides=0`. No suppression or override was added. The helper uses the existing OpenSSH 10.6p1 source-tree pin `47f321096c6163850d5b0827810b8cde8f98e2ab16f329503f8f18959e02f07e`. Proof artifacts report `proof_provider:true`; production artifacts report `proof_provider:false`.

No root action, installation, SSH connection, hardware key, HID, USB, or live configuration was used. Parent review remains required because this worker was directed not to dispatch a nested reviewer.

The 22 focused checks run the native fake provider on the host worktree. They are not VM evidence. `SUITE=crypto` is pending Task 2's exclusive lab-runner integration and must run before Task 4 is presented as complete.

Review fix round one is GREEN on the host. The helper now builds three separately compiled role-locked binaries. `privilege-verify` has no signing command or provider-selection path. `privilege-sign` decodes and validates every canonical Challenge field, including the signed purpose, all fixed identifiers, scalar values, every bounded field, argv, closed stdin policy, UTF-8, and the stock-pkexec display prefix before it consumes admission, opens the one-use PIN descriptor, or loads the selected key. Its wire limit is 65,540 bytes: a 65,536-byte protocol payload plus its four-byte length. Empty non-NUL argv elements now round-trip in both codecs and tests compare every signed field.

The proof rerun used a fresh `review5` build and passed 24 focused checks. It includes an invalid UTF-8 display frame that leaves both admission and PIN bytes unread. A fresh production build reported `{"version":1,"proof_provider":false,"offline_verify":true}`. The guest adapter now builds that production artifact too and supplies a complete valid challenge while asserting that an arbitrary dummy provider is refused before any key handle can be opened.

```text
privilege/crypto/build.sh --mode proof --source .seat-agent-build/upstream/openssh-10.6p1 --output .privilege-build/crypto/review5
OMARCHY_AUTH_PROMPTS_TEST=1 OMARCHY_PRIVILEGE_CRYPTO_PROOF=.privilege-build/crypto/review5 uv run pytest -q tests/test_privilege_protocol.py tests/test_privilege_crypto.py
24 passed in 0.23s
uvx ruff check lib/privilege_protocol.py tests/test_privilege_protocol.py tests/test_privilege_crypto.py
All checks passed!
uvx basedpyright lib/privilege_protocol.py tests/test_privilege_protocol.py tests/test_privilege_crypto.py
0 errors, 0 warnings, 0 notes
privilege/native/gate.sh all
100% tests passed, 3 tests passed
privilege/crypto/build.sh --mode production --source .seat-agent-build/upstream/openssh-10.6p1 --output .privilege-build/crypto/review-production
{"version":1,"proof_provider":false,"offline_verify":true}
```

The earlier `review5` symbol statement is retracted. A fresh verifier is role-locked at its compiled command-entry source, but `nm` still reports `sshsig_signb` and `sshkey_load_private` because the OpenSSH static objects also contain those library functions. The valid artifact proof is therefore behavioral: the separately compiled verifier rejects the signing argument shape with exit 64, while the signing binary accepts only its approval command shape. The guest suite tests that rejection directly; it does not claim an absent linked-library symbol.

Review fix round two used fresh `review11` proof and `review12-production` artifacts after every source change. The proof matrix passed 26 focused checks. It now rejects a deadline above `INT64_MAX` in Python and native signing before either descriptor read, validates strict UTF-8 including overlong sequences, surrogate values, and display-prefix truncation, and validates each required signed text field before credentials. The display-boundary proof uses an otherwise valid frame containing a complete euro sign split at the 256-byte stock display prefix, then proves both descriptor bytes remain unread. The guest adapter emits each named marker only after the corresponding focused assertion or production-artifact check, rather than using a success loop.

```text
privilege/crypto/build.sh --mode proof --source .seat-agent-build/upstream/openssh-10.6p1 --output .privilege-build/crypto/review11
OMARCHY_AUTH_PROMPTS_TEST=1 OMARCHY_PRIVILEGE_CRYPTO_PROOF=.privilege-build/crypto/review11 uv run pytest -q tests/test_privilege_protocol.py tests/test_privilege_crypto.py
26 passed in 0.22s
privilege/crypto/build.sh --mode production --source .seat-agent-build/upstream/openssh-10.6p1 --output .privilege-build/crypto/review12-production
review11 proof manifest recipe_sha256: 800e4fda798be97e8ca5d4c581846fbb32e6cb0c2c041b8164c43171fc83c071
review11 proof_provider: true
review12-production proof_provider: false
nm review11/privilege-verify | rg 'sshsig_signb|sshkey_load_private'
linked OpenSSH symbols present; no absent-symbol claim made
review11/privilege-verify --purpose approval --handle /nonexistent --provider builtin --admission-fd 3 --pin-fd 4 </dev/null
exit 64
```

Review fix round three preserves opaque protocol bytes. The helper accepts a non-UTF-8 broker boot identity in a complete signed frame, because codec rules permit any non-NUL bytes in that identity. It applies strict UTF-8 only to stock-pkexec display strings: argv, executable path, working directory, and environment policy. New real fake-provider tests reject overlong and surrogate UTF-8 argv before either descriptor read, as well as the existing valid-euro-sign display split. A fake SK enrolled with `ssh:wrong-application-v1`, signed with both flags and the approval namespace, is rejected by the approval verifier independently of key mismatch.

Fresh `review13` proof and `review14-production` artifacts passed their `artifacts.sha256` manifests. The proof run passed 29 focused checks. The guest selector for `enrolled_sk_application_verified` now runs the exact wrong-application rejection test, and the UTF-8 marker runs all three pre-PIN cases.

```text
privilege/crypto/build.sh --mode proof --source .seat-agent-build/upstream/openssh-10.6p1 --output .privilege-build/crypto/review13
patching file Makefile.in
OMARCHY_AUTH_PROMPTS_TEST=1 OMARCHY_PRIVILEGE_CRYPTO_PROOF=.privilege-build/crypto/review13 uv run pytest -q tests/test_privilege_protocol.py tests/test_privilege_crypto.py
29 passed in 0.28s
privilege/crypto/build.sh --mode production --source .seat-agent-build/upstream/openssh-10.6p1 --output .privilege-build/crypto/review14-production
patching file Makefile.in
sha256sum -c .privilege-build/crypto/review13/artifacts.sha256
4 artifacts OK
sha256sum -c .privilege-build/crypto/review14-production/artifacts.sha256
4 artifacts OK
uvx ruff check lib/privilege_protocol.py tests/test_privilege_protocol.py tests/test_privilege_crypto.py
All checks passed!
uvx basedpyright lib/privilege_protocol.py tests/test_privilege_protocol.py tests/test_privilege_crypto.py
0 errors, 0 warnings, 0 notes
privilege/native/gate.sh all
100% tests passed, 3 tests passed
bash -n privilege/crypto/build.sh privilege/crypto/crypto_suite.sh
```

Review fix round four closes the two remaining test gaps from round three. The RED evidence was review coverage: the pre-PIN refusal test covered only three argv cases, and the production arbitrary-provider check asserted only the exit status. The existing helper already rejected the new cases, so no runtime RED failure occurred. The GREEN test now sends separate canonical frames with invalid UTF-8 in executable path, working directory, and environment policy. Each refusal leaves both admission and PIN descriptors unread. The existing valid euro-sign display split, overlong and surrogate argv cases, and positive opaque broker boot identity remain in the 32-test run.

The guest crypto suite now reads both descriptors after the production helper rejects an arbitrary provider. It emits `production_manifest_rejects_proof_provider` only when the signer refuses and both original descriptor values remain available. The same check ran directly against a fresh host production artifact with a complete valid frame: signer exit `1`, admission `A`, PIN `1234`. The production verifier reported `{"version":1,"proof_provider":false,"offline_verify":true}`. No device or host credential was opened.

Fresh `review15-proof` and `review16-production` artifact manifests each verified four files. Both retain the authenticated OpenSSH 10.6p1 source-tree digest `47f321096c6163850d5b0827810b8cde8f98e2ab16f329503f8f18959e02f07e`. Their recipe SHA-256 values are `f518870ea60c8e2d201f241406c64352185b17f3a6793719b036ec45845f03aa` and `9421f780fad8fc6f6532a1f439c9146402b6f26e90d17e30cc18d063fb3cd3af`, respectively. The new guest suite has not yet run in the VM; Task 2's sole VM owner must rerun `SUITE=crypto` after this commit.

```text
privilege/crypto/build.sh --mode proof --source .seat-agent-build/upstream/openssh-10.6p1 --output .privilege-build/crypto/review15-proof
patching file Makefile.in
OMARCHY_AUTH_PROMPTS_TEST=1 OMARCHY_PRIVILEGE_CRYPTO_PROOF=.privilege-build/crypto/review15-proof uv run pytest -q tests/test_privilege_protocol.py tests/test_privilege_crypto.py
32 passed in 0.24s
privilege/crypto/build.sh --mode production --source .seat-agent-build/upstream/openssh-10.6p1 --output .privilege-build/crypto/review16-production
patching file Makefile.in
sha256sum -c .privilege-build/crypto/review15-proof/artifacts.sha256
4 artifacts OK
sha256sum -c .privilege-build/crypto/review16-production/artifacts.sha256
4 artifacts OK
review16-production/privilege-sign arbitrary-provider exit=1 admission=A pin=1234
make gate
All checks passed!
0 errors, 0 warnings, 0 notes
bash -n privilege/crypto/crypto_suite.sh
shellcheck privilege/crypto/crypto_suite.sh
git diff --check -- tests/test_privilege_crypto.py privilege/crypto/crypto_suite.sh
```

## Final guest evidence for 983b169

The sole VM owner ran `OMARCHY_PRIVILEGE_LAB=1 privilege/lab/run.sh crypto` for the reviewed source. The guest exited 0 and powered down. `.privilege-build/serial/crypto.log` records `32 passed in 0.19s`, each of the eight named checks after its assertion, production capabilities `proof_provider:false` and `offline_verify:true`, and the final `crypto passed` marker. The production provider-refusal assertion checked both original credential descriptor contents before its marker. `.privilege-build/reports/crypto.json` has all eight checks true. The controller independently read the report and serial markers. CPP and Python source re-reviews had no actionable findings; final guest-evidence review returned no actionable findings. No physical authenticator or host privilege operation was used.

## Round five: existing owner SK application

The earlier 32-test proof used fake keys with `application=ssh:omarchy-privilege-approval-v1`. Both existing trusted owner public keys instead declare `application=ssh:ntw`, as established by the controller's public-key metadata inspection. The helper's old application check would refuse those keys. This round sets the v1 approval application to `ssh:ntw` in both signing and verification. The distinct SSHSIG namespace `omarchy-privilege-approval-v1` remains unchanged. The caller still supplies the expected enrolled public key; the verifier compares it with the cryptographically verified signing key and requires both UP and UV. Tests use only generated fake-provider keys, not either owner key or a physical authenticator.

RED used the unchanged `review15-proof` helper after switching the positive fake-provider fixtures to `ssh:ntw` and adding the old application to the refusal cases:

```text
OMARCHY_AUTH_PROMPTS_TEST=1 OMARCHY_PRIVILEGE_CRYPTO_PROOF=.privilege-build/crypto/review15-proof uv run pytest -q tests/test_privilege_crypto.py::test_fake_provider_cryptographically_checks_each_approval_flag_combination tests/test_privilege_crypto.py::test_fake_provider_privilege_sign_consumes_admission_and_pin_before_one_signature tests/test_privilege_crypto.py::test_verifier_refuses_wrong_sk_application
3 failed, 4 passed in 0.19s
```

The failures were the expected `ssh:ntw` signer and verifier refusals and acceptance of the old application. After changing one shared C application constant, the fresh proof and production builds passed these checks:

```text
privilege/crypto/build.sh --mode proof --source .seat-agent-build/upstream/openssh-10.6p1 --output .privilege-build/crypto/review17-proof
privilege/crypto/build.sh --mode production --source .seat-agent-build/upstream/openssh-10.6p1 --output .privilege-build/crypto/review18-production
OMARCHY_AUTH_PROMPTS_TEST=1 OMARCHY_PRIVILEGE_CRYPTO_PROOF=.privilege-build/crypto/review17-proof uv run pytest -q tests/test_privilege_protocol.py tests/test_privilege_crypto.py
33 passed in 0.26s
make gate
All checks passed!; 0 errors, 0 warnings, 0 notes
sha256sum -c .privilege-build/crypto/review17-proof/artifacts.sha256
sha256sum -c .privilege-build/crypto/review18-production/artifacts.sha256
4 artifacts OK in each manifest
bash -n privilege/crypto/build.sh privilege/crypto/crypto_suite.sh
shellcheck privilege/crypto/crypto_suite.sh
git diff --check -- privilege/crypto/approval-helper.c tests/test_privilege_crypto.py
```

Both manifests retain the authenticated OpenSSH source-tree SHA-256 `47f321096c6163850d5b0827810b8cde8f98e2ab16f329503f8f18959e02f07e`. The proof recipe SHA-256 is `80244d270f4df82078c1b94957f2e1c8fb7fa8745101de59d3ceec6fb531f9af`; the production recipe SHA-256 is `edbb27ab74e57c34dafdbbd53f431796e5abc7ec5c99cb22457d1aef92d192cf`. The fresh verifiers report `proof_provider:true` for proof and `proof_provider:false` for production, both with `offline_verify:true`. A complete valid frame supplied to the production signer with an arbitrary provider was refused with exit `1`; its admission and PIN descriptors still contained `A` and `1234`. The sole VM owner must rerun `SUITE=crypto` for this new commit. No VM or physical key operation ran in this round.

## Final owner-key-compatible guest proof

The controller ran `OMARCHY_PRIVILEGE_LAB=1 privilege/lab/run.sh crypto` for source `3994110`, which requires the existing owner application `ssh:ntw` and keeps the distinct approval SSHSIG namespace. The command exited 0 and the VM powered down. `.privilege-build/serial/crypto.log` records `33 passed in 0.20s`, all eight asserted check markers, production `proof_provider:false`, both original credential descriptor contents after arbitrary-provider refusal, and `crypto passed`. `.privilege-build/reports/crypto.json` has all eight checks true. Guest source SHA-256: `bf6ec8f5cb5f635597fb9fe04ac28dcd15adce4417c6dd28d2561c7721e5e792`. Controller command log: `.superpowers/sdd/2026-10-23-remote-privilege-approval/task-4-final-vm-controller.log`.

The final C++ review found no source or guest-proof defect; its only remaining item was this stale pending-evidence statement. The final Python test review returned spec PASS, quality PASS, and no actionable findings. This appendix supersedes every earlier statement that the round-five VM gate is pending. No physical key, real credential creation, host privilege, or live installation was used.
