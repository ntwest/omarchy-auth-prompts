# M4 part 1: the key helper and the laptop proof — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Rust tasks also follow the `writing-rust` skill: `/mnt/workspace/workspaces/agent-plugins/marketplace/plugins/writing-rust/skills/writing-rust/SKILL.md` (read it first; its gate is part of DONE).

**Goal:** Build `auth-prompts-fido2`, the one program that talks to a YubiKey for M4, and prove on the laptop that the secret it computes opens a LUKS slot enrolled by `systemd-cryptenroll`.

**Architecture:** A Cargo workspace `boot/` with one library crate `keys` (pure rules + sysfs discovery + a small safe wrapper over `libfido2-sys`, behind a `Backend` trait with a test-mode fake) and one binary `auth-prompts-fido2` (subcommands `list`, `info`, `retries`, `probe`, `secret`; JSON in and out; exact exit codes). The Python side learns the helper's name (`names.py`) and its tool path (`settings.py`). A manual tool runs the end-to-end proof on the laptop; **if the proof fails, everything after it stops.**

**Tech Stack:** Rust 1.99.0 (mise), `libfido2-sys` 0.5.1 over system libfido2 1.17.0, `serde`/`serde_json`, `base64`, `zeroize`, `libc`; stdlib Python 3.14 for the repo glue; bash for the proof tool.

**Spec:** `docs/superpowers/specs/2026-10-09-m4-boot-unlock-design.md` (this branch). Machine plan: machine-configuration-omarchy-main `docs/plans/2026-10-09-systemd-boot-unlock.md`.

**Where this sits.** M4 is four plans, each written when the previous one has landed, because each depends on what the previous one proves:

| Part | Builds | Written after |
|---|---|---|
| **1 (this)** | `keys` crate, `auth-prompts-fido2`, `names.py`/`settings.py`, the laptop proof | — |
| 2 | `unlock-core` (state machine, protocol), `luks`, `plymouth`, the coordinator, theme, initcpio hooks, units, guard | the proof passes; the Plymouth queue test (first task of part 2) |
| 3 | `remote-unlock` client and `--proxy`, `turns.py`/`keyuse.py` changes, fake-dropbear tests | part 2's protocol is fixed |
| 4 | key-read migration (`keys.read_info`, rollback switch, `tools/compare-key-readers`), per-machine build in `install.py`, rollout | part 1 has been used for parts 2–3 |

## Global Constraints

- Toolchain `rust 1.99.0`, pinned twice: `boot/mise.toml` (`[tools] rust = "1.99.0"`, so plain `cargo` in `boot/` resolves through mise's shim; run `mise trust boot/mise.toml` once) and `boot/rust-toolchain.toml`. Every cargo command below runs **in `boot/`**. `Cargo.lock` committed; the Makefile builds `--locked`.
- `rust-version = "1.99"`, `edition = "2024"`; workspace lints = `strict-lints.toml`'s table under `[workspace.lints.clippy]` (lint names with **underscores**: cargo 1.99 deprecates the dashed spellings), `[lints] workspace = true` in every crate.
- writing-rust's `resolve_gate.sh --run` must be pointed at **each crate directory** (`boot/crates/keys`, `boot/bins/auth-prompts-fido2`): on the virtual workspace root its `cargo fmt --check --manifest-path` fails with "Failed to find targets". Both crates pass it (checked while writing this plan).
- **Never** call `fido_dev_info_manifest` or any libfido2 enumeration: devices come from sysfs only (`/sys/class/hidraw/*/device/report_descriptor` containing `06 D0 F1`).
- `fido_init(FIDO_DISABLE_U2F_FALLBACK)` once per process before any device call.
- `rp` must equal `io.systemd.cryptsetup`; salt exactly 32 bytes; credential id 1–1023 bytes; base64 = standard alphabet with padding only; in `secret` input `client_pin_required` and `up_required` must be present booleans and `uv_required` must be present, boolean or `null` (null = the token has no `fido2-uv-required`); anything else → exit 2 with nothing sent to the key.
- Assertion exactly as systemd v261 `libfido2-util.c`: client data hash 32 zero bytes; device option defaults `up = true`, `uv = false`, `clientPin = false`, overridden by getInfo; `set_up(up_required ? TRUE : FALSE)` only if the device's `up` is true; `set_uv(uv_required ? TRUE : FALSE)` only if the device's `uv` is true and `uv_required` is not null; PIN passed iff `client_pin_required`; `FIDO_EXT_HMAC_SECRET` + `set_hmac_salt` before `allow_cred`; secret = `hmac_secret_ptr(a, 0)`, exactly 32 bytes. Deliberate difference: systemd retries on `PIN_REQUIRED`/`UP_REQUIRED` for old "if needed" tokens; we exit 8.
- `probe` = same assertion without extension and PIN, `up` FALSE if the device's `up` is true else unset, `uv` unset: `FIDO_OK` → present, `FIDO_ERR_NO_CREDENTIALS` → absent, else error.
- Exit codes: 0 ok; 1 other; 2 usage/refused input; 3 `PIN_INVALID`; 4 `PIN_AUTH_BLOCKED`/`UV_BLOCKED`; 5 `NO_CREDENTIALS`; 6 `ACTION_TIMEOUT`/deadline/SIGTERM; 7 `PIN_BLOCKED`; 8 `PIN_REQUIRED`/`UP_REQUIRED`. Errors: one JSON line on stderr `{"error": "<text>", "code": N}`.
- Timeouts: `fido_dev_set_timeout` is set **before** `fido_dev_open` (the open's own CTAPHID_INIT exchange uses it): 5000 ms for `list`/`info`/`retries`/`probe`, 30000 ms for `secret`; `--timeout-ms` overrides. A **hard deadline** (`alarm`, timeout + 2 s, re-armed per device) covers what that doesn't (the flock retries inside `fido_dev_open`): its `SIGALRM` handler writes the exit-6 JSON with `write(2)` and `_exit(6)`.
- Every libfido2 call ends through one rule (`keys::classify` + `Device::finish`): a cancel request (flag or pending SIGTERM) → `Cancelled`; `FIDO_ERR_TX`/`FIDO_ERR_RX` (libfido2's own receive timeout, an interrupted wait, a key that stopped answering) → `Deadline`; both send `CTAPHID_CANCEL` and exit 6. Retry counts are `None` only for a CTAP error from the key, never for a cancel or transport failure.
- `list` lists **every** sysfs FIDO node: a key whose read fails appears as `{"path", "error", "code"}` instead of vanishing, so an "exactly one key" check can't be fooled by a second key that didn't answer.
- The passphrase is written straight to fd 1 from its `Zeroizing<String>` (44 bytes reserved, so encoding never reallocates): no `serde_json::Value` copy and no stdout-buffer copy.
- SIGTERM is blocked for the whole process except during device waits (`fido_dev_set_sigmask`); the handler only sets a flag; then `fido_dev_cancel`, close, exit 6.
- PIN and secret buffers are `Zeroizing`; nothing secret on stderr; `aaguid` 32 lowercase hex; `pin_retries`/`uv_retries` int or `null`.
- Test mode: the fake backend only when `OMARCHY_AUTH_PROMPTS_TEST=1` **and** `OMARCHY_AUTH_PROMPTS_FIDO2_FAKE` names a file; test flag without a fake → touches no device, exit 1.
- Python: stdlib only, `/usr/bin/python3`; `make gate` and `make test` green before every commit; work only in this worktree (`/mnt/workspace/workspaces/omarchy-auth-prompts-m4`, branch `m4-boot-unlock`).
- Security-keys rules (`skills/security-keys/SKILL.md`): no libfido2 tool and no real-key run while a `pkexec` may be pending; real keys are touched **only** in Task 7, by the user, in their own terminal. No unit or integration test opens a real device.

## Review Focus

1. A key unplugged (or wedged) in the middle of a call: the helper must exit within its deadline with a JSON error, never hang. → Task 5, `test_deadline_on_hanging_device`.
2. Token JSON with surprising but valid encodings (base64 with padding variations, `uv_required: null`) versus garbage (url-safe alphabet, whitespace, wrong lengths): accept exactly the standard alphabet with padding, refuse the rest before touching the key. → Task 2, `rejects_noncanonical_base64` and `uv_required_null_means_omit`.
3. A PIN with non-ASCII characters, or typed with a trailing newline: exactly one trailing `\n` stripped, every other byte passed through. → Task 5, `test_pin_fd_strips_one_newline_only`.
4. hidraw nodes that are not FIDO, or whose descriptor can't be read: skipped and never opened. → Task 3, `skips_non_fido_and_unreadable`.
5. Two helper calls on the same key at once (libfido2's flock): the second waits inside its deadline and fails cleanly, the key is not wedged. → Task 5, `test_second_caller_times_out_cleanly` (fake backend models the lock).


## Quality: tests, static checks, reviews

Every chunk is built to the user's plugins, not just to green tests:

| Layer | Rust (`boot/`) | Python (`lib/`, `tests/`) | Shell (`tools/`) |
|---|---|---|---|
| Conventions | writing-rust skill (`…/writing-rust/skills/writing-rust/SKILL.md`) | writing-python skill (`…/writing-python/skills/writing-python/SKILL.md`) | `set -euo pipefail`, quoting |
| Static | `cargo fmt --check`, clippy **pedantic** + `undocumented_unsafe_blocks`, `-D warnings`; writing-rust `resolve_gate.sh --run` per crate | ruff (strict set in `pyproject.toml`) + basedpyright **strict** (`make gate`) | `bash -n`, `shellcheck` |
| Unit tests | `#[cfg(test)]` in every module with logic (`rules`, `sysfs`, `lib`, `backend`, `ffi`'s pure parts, the binary's `cli`) | pytest per touched module | the tool's test-mode refusal |
| Property tests | `proptest` on the input parser and the assertion plan | — | — |
| Integration | `tests/cli.rs` drives the real binary against the fake (deadlines, SIGTERM, stuck open, two callers, fd edge cases) | existing suite (`make test`) | — |
| Review | `rust-reviewer` (writing-rust) on each Rust task; `unsafe` reviewed hardest | `python-reviewer` (writing-python) on Task 6 | — |
| End of each chunk | **adversarial-review** skill: one fresh reviewer, read-only, lenses *correctness, races and timing, edge-case inputs, secret handling, `unsafe` soundness*; punchlist verified and fixed before the next chunk | same | same |

Races here are between **processes** (libfido2's per-device `flock`, SIGTERM during a wait, a key held by `ssh-sk-helper` or the polkit helper), not threads: the helper is single-threaded. They are covered by the fake's `locked`/`hang`/`stuck_open` devices, the hard deadline, and the SIGTERM test; the laptop proof checks the real key once. Optional, if the user agrees to install them (`pacman -S cargo-audit cargo-deny`, a password dialog): `cargo audit` and `cargo deny check` on `Cargo.lock` before 1B's commit. Miri isn't used: it needs a nightly toolchain and can't run the FFI.

## Coordination with `main` and the C2 session (handoff 2026-10-10)

From the C2 live-test session's handoff (`…/09a85a46-…/scratchpad/handoff-to-m4.md`):

- `main` is 3 commits ahead of this branch's base and of origin, **not pushed**: `82af7e3` key recovery (replug notice, guarded USB-port reset that refuses while any process holds a FIDO node, so a running helper correctly blocks it; it uses `keys.devices()` and `keys.plug_identity()`), `dc67919` (card hold-back 1 s), `6188234` (`confirm_scan` row in `lib/settings.py`). A merge into this branch is conflict-free today; it must happen before Task 6.
- Live facts: the key wedged on 2026-10-09 ("CTAP channel busy"; fixed by a replug), which is Review Focus 1; omarchy-main often runs at load 6–11, so live timings need margin (the integration tests' margins are already generous); hold a key for tests with `flock -o /dev/hidrawN sleep N`; never `pgrep -f`/`pkill -f` in repo code (the proof tool uses `pgrep -x`).

**To decide with the user (both sessions hold until then):**
1. Push `main`, and whether `m4-boot-unlock` merges or rebases on it. Recommendation: push after the C2 session's live tests pass; **merge** `main` into `m4-boot-unlock` (the branch carries plan commits other sessions may cite by hash).
2. The C2 session's proposed inotify "push" for the polkit waiter: touches `lib/polkit_session.py` / `lib/keywatch.py`. Recommendation: the C2 session owns those; M4 part 3 owns its changes to `lib/turns.py` / `lib/keyuse.py` and starts only after C2's work is merged.
3. The `pam_u2f` log-filter fix (root, password dialog): the C2 session's, done by it.
4. Ownership of `lib/keys.py`: recommendation: M4 part 4 owns only the **read** functions (`token_info`, the `parse_*` helpers, their callers); `devices()` and `plug_identity()` (sysfs, used by key recovery) stay as they are and shared.

## Chunks

Executed and reviewed one at a time; each ends with a stop for the user's review.

| Chunk | Tasks | What | Lines |
|---|---|---|---|
| [1A](2026-10-10-m4-part1a-scaffold-rules.md) | 1–3 | workspace + gate, input rules and systemd's assertion plan, sysfs discovery | ~639 |
| [1B](2026-10-10-m4-part1b-device-helper.md) | 4–5 | `Info`/errors, the libfido2 wrapper (`unsafe`), the fake, the `auth-prompts-fido2` binary | ~1503 |
| [1C](2026-10-10-m4-part1c-python-proof.md) | 6–7 | `names.py`/`settings.py`, the laptop proof (stop-gate) | ~186 |

Most of the length is the finished code itself (compiled, linted and tested in a scratch copy while writing); the prose per task is short.

---

## File structure

```
boot/
  mise.toml, rust-toolchain.toml   pin rust 1.99.0
  Cargo.toml                       workspace, shared deps, workspace lints
  Cargo.lock
  crates/keys/
    Cargo.toml
    src/lib.rs                     Info, KeyError; module list
    src/rules.rs                   pure: input validation, assertion plans, exit-code mapping
    src/sysfs.rs                   FIDO hidraw discovery from a sysfs root (opens no device)
    src/ffi.rs                     the only unsafe module: safe wrapper over libfido2-sys
    src/backend.rs                 Backend trait, RealBackend (ffi), FakeBackend (JSON file)
  bins/auth-prompts-fido2/
    Cargo.toml
    src/main.rs                    argument parsing, JSON IO, signals, exit codes
    tests/cli.rs                   the CLI contract against the fake
lib/names.py, lib/settings.py      know the helper
tests/conftest.py, tests/test_names.py, tests/test_settings.py
tools/fido2-luks-proof             the laptop proof (bash), run by the user
Makefile, .gitignore
```

All Rust and the proof tool below were compiled, linted (`cargo clippy -- -D warnings` with the workspace table, and writing-rust's `--run` per crate) and tested (32 tests, fake backend only) in a scratch copy while this plan was written; the code is that copy.

