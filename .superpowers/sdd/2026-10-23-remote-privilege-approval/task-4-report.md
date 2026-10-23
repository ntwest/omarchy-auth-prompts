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
