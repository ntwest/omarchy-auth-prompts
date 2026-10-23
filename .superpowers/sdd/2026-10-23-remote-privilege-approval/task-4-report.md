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

Compiled-artifact inspection also found neither `sshsig_signb` nor `sshkey_load_private` in `review5/privilege-verify`; both symbols are present in the separately compiled signing binaries. A production helper run with a valid canonical approval frame, `/tmp/sk-dummy.so`, and live admission/PIN descriptor bytes returned failure while both descriptor bytes remained unread. That proves production rejects the unapproved provider before credential consumption or handle loading.
