---
kind: plan
status: partial
owner: ntw
created: 2026-10-10
last_verified: 2026-12-05
---

# M4: boot unlock with a key, the password, or from another machine — the phased plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Rust tasks follow the writing-rust skill, Python tasks the writing-python skill (paths under "Quality" below).

**Goal:** omarchy-main's root opens at boot with either YubiKey + PIN, the password or the recovery key at the keyboard, or from the laptop/basement with the key plugged in there (`remote-unlock omarchy-main`, or plain `ssh omarchy-main` offering it); the screens match `ntw.polkit`/`ntw.ssh-askpass`; and every YubiKey read on every machine goes through one tool.

**Architecture:** Rust for everything that runs in the boot image or talks to the key directly (`boot/`: the `keys` library, `auth-prompts-fido2`, later the unlock coordinator); stdlib Python for the host glue (`remote-unlock`, the existing login code), which calls the Rust helper for every key operation.

**Spec:** `docs/specs/2026-10-09-m4-boot-unlock-design.md`. **Behaviour and rollout:** machine-configuration-omarchy-main `docs/plans/2026-10-09-systemd-boot-unlock.md` (the machine plan; it wins on behaviour).

**Branch:** work on `m4-boot-unlock` (worktree `/mnt/workspace/workspaces/omarchy-auth-prompts-m4`), merged into **`master`** at the end of each phase (the default branch was renamed from `main` on 2026-10-10, here and on GitHub).

## Phases

Each phase ends with its gates green, its review done (see Quality), a merge into `master`, and a stop for the user. A later phase's detailed tasks are written when the phase before it has landed, because each depends on what the previous one proves.

| Phase | Builds | Gate to start | Status |
| --- | --- | --- | --- |
| **0** | Coordination and housekeeping | — | mostly done (below) |
| **1A** | `boot/` workspace + gate; input rules and systemd's assertion plan; sysfs discovery | 0 | tasks below |
| **1B** | `Info`/errors, the libfido2 wrapper (`unsafe`), the fake key, the `auth-prompts-fido2` binary | 1A merged | tasks below |
| **1C** | `names.py`/`settings.py`; **the laptop proof** (stop-gate) | 1B merged | tasks below |
| **2** | The unlock coordinator, its Plymouth theme, the initcpio hooks, units and guard | 1C proof PASS | outline below |
| **3** | `remote-unlock` and the locked-disk `--proxy`; `turns.py`/`keyuse.py` | 2's protocol fixed; C2's polkit work merged | outline below |
| **4** | Key reads move onto the helper; per-machine build in `install.py`; rollout to all three machines | 3 merged | outline below |
| **5** | The machine rollout: laptop rehearsal, then omarchy-main (machine plan steps 2–10) | 4 merged; prerequisites | outline below |

**Parallel track, owned by the C2 live-test session** (branch `c2-live-fixes`, worktree `…/omarchy-auth-prompts-c2live`): its Task 18 steps 10–14 (live ssh tests, contact sheet, final checks) and Task 19 leftovers (yk-ssh → sk-ssh rename, parked minors); the proposed inotify "push" for the polkit waiter; the `pam_u2f` log-filter fix. It merges into `master` on its own; Phase 3 starts after its `polkit_session.py`/`keywatch.py` work has landed.

## Global Constraints

- Toolchain `rust 1.99.0`, pinned twice: `boot/mise.toml` (`[tools] rust = "1.99.0"`, so plain `cargo` in `boot/` resolves through mise's shim; run `mise trust boot/mise.toml` once) and `boot/rust-toolchain.toml`. Every cargo command below runs **in `boot/`**. `Cargo.lock` committed; the Makefile builds `--locked`.
- `rust-version = "1.99"`, `edition = "2024"`; workspace lints = `strict-lints.toml`'s table under `[workspace.lints.clippy]` (lint names with **underscores**: cargo 1.99 deprecates the dashed spellings), `[lints] workspace = true` in every crate.
- writing-rust's `resolve_gate.sh --run` must be pointed at **each crate directory** (`boot/crates/keys`, `boot/bins/auth-prompts-fido2`): on the virtual workspace root its `cargo fmt --check --manifest-path` fails with "Failed to find targets". Both crates pass it (checked while writing this plan).
- **Never** call `fido_dev_info_manifest` or any libfido2 enumeration: devices come from sysfs only (`/sys/class/hidraw/*/device/report_descriptor` containing `06 D0 F1`).
- `fido_init(FIDO_DISABLE_U2F_FALLBACK)` once per process before any device call.
- `rp` must equal `io.systemd.cryptsetup`; salt exactly 32 bytes; credential id 1–1023 bytes; base64 = standard alphabet with padding only; in `secret` input `client_pin_required` and `up_required` must be present booleans and `uv_required` must be present, boolean or `null` (null = the token has no `fido2-uv-required`); anything else → exit 2 with nothing sent to the key.
- Assertion exactly as systemd v261 `libfido2-util.c`: client data hash 32 zero bytes (`rules::CLIENTDATA_HASH`, carried in every `Plan`, sent by `ffi` from the plan and recorded by the fake from the plan, so a test sees what would really be sent); device option defaults `up = true`, `uv = false`, `clientPin = false`, overridden by getInfo; `set_up(up_required ? TRUE : FALSE)` only if the device's `up` is true; `set_uv(uv_required ? TRUE : FALSE)` only if the device's `uv` is true and `uv_required` is not null; PIN passed iff `client_pin_required`; `FIDO_EXT_HMAC_SECRET` + `set_hmac_salt` before `allow_cred`; secret = `hmac_secret_ptr(a, 0)`, exactly 32 bytes. Deliberate difference: systemd retries on `PIN_REQUIRED`/`UP_REQUIRED` for old "if needed" tokens; we exit 8.
- `probe` = same assertion without extension and PIN, `up` FALSE if the device's `up` is true else unset, `uv` unset: `FIDO_OK` → present, `FIDO_ERR_NO_CREDENTIALS` → absent, else error.
- Exit codes: 0 ok; 1 other; 2 usage/refused input; 3 `PIN_INVALID`; 4 `PIN_AUTH_BLOCKED`/`UV_BLOCKED`; 5 `NO_CREDENTIALS`; 6 `ACTION_TIMEOUT`/deadline/SIGTERM; 7 `PIN_BLOCKED`; 8 `PIN_REQUIRED`/`UP_REQUIRED`. Errors: one JSON line on stderr `{"error": "<text>", "code": N}`.
- Timeouts: `fido_dev_set_timeout` is set **before** `fido_dev_open` (no precondition; the open's own CTAPHID_INIT exchange uses it); `fido_dev_set_sigmask` only **after** a successful open (libfido2 1.17 returns `FIDO_ERR_INVALID_ARGUMENT` while the handle has no `io_handle`, `dev.c`; the fake can't catch this, the laptop proof does): 5000 ms for `list`/`info`/`retries`/`probe`, 30000 ms for `secret`; `--timeout-ms` overrides. A **hard deadline** (`alarm`, timeout + 2 s, re-armed per device) covers what that doesn't. Before device work its `SIGALRM` handler exits at once (`write(2)` + `_exit(6)`). During device work it first sets the cancel flag (an interrupted touch wait returns, `CTAPHID_CANCEL` is sent, exit 6 through the normal path) and re-arms a 1 s backstop; only if that fires too (stuck in `fido_dev_open`'s flock retries, where nothing reads the flag) does it `_exit(6)`.
- Every libfido2 call ends through one rule (`keys::classify` + `Device::finish`): a cancel request (flag or pending SIGTERM) → `Cancelled`; `FIDO_ERR_TX`/`FIDO_ERR_RX` (libfido2's own receive timeout, an interrupted wait, a key that stopped answering) → `Deadline`; both send `CTAPHID_CANCEL` and exit 6. Retry counts are `None` only for a CTAP error from the key, never for a cancel or transport failure.
- `list` lists **every** sysfs FIDO node: a key whose read fails appears as `{"path", "error", "code"}` instead of vanishing, so an "exactly one key" check can't be fooled by a second key that didn't answer.
- The passphrase is written straight to fd 1 from its `Zeroizing<String>` (44 bytes reserved, so encoding never reallocates): no `serde_json::Value` copy and no stdout-buffer copy.
- SIGTERM: **before** any device call (reading stdin and the PIN pipe) it ends the process at once with the exit-6 JSON; `device_phase()` blocks it **first** and only then sets the flag (a SIGTERM before the block still exits at once; one after it stays pending), `Device::open` refuses to start when a cancel is already pending, and from then on SIGTERM is blocked except during device waits (`fido_dev_set_sigmask`), its handler only sets a flag, then `fido_dev_cancel`, close, exit 6. Input reads have their own hard deadline (30 s), so a writer that never closes its end can't hang the helper. A cancel during `list` stops the walk and exits 6; it never becomes an entry.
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
| --- | --- | --- | --- |
| Conventions | writing-rust skill (`…/writing-rust/skills/writing-rust/SKILL.md`) | writing-python skill (`…/writing-python/skills/writing-python/SKILL.md`) | `set -euo pipefail`, quoting |
| Static | `cargo fmt --check`, clippy **pedantic** + `undocumented_unsafe_blocks`, `-D warnings`; writing-rust `resolve_gate.sh --run` per crate | ruff (strict set in `pyproject.toml`) + basedpyright **strict** (`make gate`) | `bash -n`, `shellcheck` |
| Unit tests | `#[cfg(test)]` in every module with logic (`rules`, `sysfs`, `lib`, `backend`, `ffi`'s pure parts, the binary's `cli`) | pytest per touched module | the tool's test-mode refusal |
| Property tests | `proptest` on the input parser and the assertion plan | — | — |
| Integration | `tests/cli.rs` drives the real binary against the fake (deadlines, SIGTERM during input, a wait and `list`, stuck open, two processes on one shared lock, fd edge cases) | existing suite (`make test`) | — |
| Review | `rust-reviewer` (writing-rust) on each Rust task; `unsafe` reviewed hardest | `python-reviewer` (writing-python) on Task 6 | — |
| End of each chunk | **adversarial-review** skill: one fresh reviewer, read-only, lenses *correctness, races and timing, edge-case inputs, secret handling, `unsafe` soundness*; punchlist verified and fixed before the next chunk | same | same |

Races here are between **processes** (libfido2's per-device `flock`, SIGTERM during a wait, a key held by `ssh-sk-helper` or the polkit helper), not threads: the helper is single-threaded. They are covered by the fake's real per-device `flock` with `hold_ms` (two processes contending), its `hang`/`stuck_open` devices, the input deadline, the hard deadline, and the SIGTERM test; the laptop proof checks the real key once. Optional, if the user agrees to install them (`pacman -S cargo-audit cargo-deny`, a password dialog): `cargo audit` and `cargo deny check` on `Cargo.lock` before 1B's commit. Miri isn't used: it needs a nightly toolchain and can't run the FFI.

---

## Phase 0: coordination and housekeeping

Done on 2026-10-10:

- [x] `m4-boot-unlock` (spec, plans) merged into the default branch; `make gate` and all 974 tests green on the result; pushed.
- [x] The C2 session's three commits (`82af7e3` key recovery, `dc67919` card hold-back 1 s, `6188234` `confirm_scan` row) are on it.
- [x] Default branch renamed **`main` → `master`** on GitHub (`gh api …/branches/main/rename`) and locally (`git branch -m`, upstream `origin/master`, `origin/HEAD` → `master`). `c2-live-fixes` is unaffected (it is a separate branch).

Still to do:

- [ ] The other checkouts follow the rename (each needs an SSH connection with a YubiKey touch): on the laptop (`~/Work/omarchy-auth-prompts`) and, if it has one, the basement:
  `git branch -m main master && git fetch origin --prune && git branch -u origin/master master && git remote set-head origin -a`.
- [x] `m4-boot-unlock` fast-forwarded to `master` (it now contains everything, the C2 session's commits included).
- [x] `plans/luks.md` and `plans/README.md` point at this plan, the spec and the machine plan; luks.md's 2026-09 sections are marked history, and it now forbids `rd.luks.*` on the kernel line and any wipe of slot 0 or the password slot (its old "setup 2a" is not planned).
- [ ] Decisions (recommendations; the user confirms):
  1. ~~Push and merge~~ done as above.
  2. The inotify waiter: the C2 session owns `lib/polkit_session.py`/`lib/keywatch.py`; Phase 3 owns its changes to `lib/turns.py`/`lib/keyuse.py` and starts after C2's work lands.
  3. The log-filter fix: the C2 session's.
  4. `lib/keys.py`: Phase 4 owns only the read functions (`token_info`, `parse_*`, their callers); `devices()` and `plug_identity()` (sysfs; used by key recovery) stay shared and unchanged.

Live facts carried from the C2 handoff: the key wedged on 2026-10-09 ("CTAP channel busy"; a replug fixed it): Review Focus 1. omarchy-main often runs at load 6–11: live timings need margin. Hold a key for tests with `flock -o /dev/hidrawN sleep N`. Never `pgrep -f`/`pkill -f` in repo code. systemd D-Bus polkit clients give up at 25 s.

---

## Phase 1: the key helper and the laptop proof

### Phase 1 file structure

```text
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

All Rust and the proof tool below were compiled, linted (`cargo clippy -- -D warnings` with the workspace table, and writing-rust's `--run` per crate) and tested (67 tests, fake backend only) in a scratch copy while this plan was written; the code is that copy.

### Phase 1A: scaffold, rules, sysfs (Tasks 1–3)

Pure code only: nothing opens a device or needs root. Ends with the adversarial review, a merge into `master`, and a stop.

#### Task 1: Workspace scaffold and the gate

**Files:**

- Create: `boot/mise.toml`, `boot/rust-toolchain.toml`, `boot/Cargo.toml`, `boot/crates/keys/Cargo.toml`, `boot/crates/keys/src/lib.rs` (stub), `boot/bins/auth-prompts-fido2/Cargo.toml`, `boot/bins/auth-prompts-fido2/src/main.rs` (stub)
- Modify: `Makefile`, `.gitignore`

**Interfaces:**

- Produces: `make gate` = ruff + basedpyright + `cargo fmt --check` + `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`; `make test` adds `test-rust` (`cargo test --workspace --locked` in test mode); `make build-rust` builds release and installs `bin/auth-prompts-fido2`.

- [ ] **Step 1: Toolchain pins**

`boot/mise.toml`:

```toml
[tools]
rust = "1.99.0"
```

`boot/rust-toolchain.toml`:

```toml
[toolchain]
channel = "1.99.0"
components = ["rustfmt", "clippy"]
```

Run: `mise trust boot/mise.toml && cd boot && cargo --version` → `cargo 1.99.0`.

- [ ] **Step 2: Manifests**

`boot/Cargo.toml`:

```toml
[workspace]
resolver = "3"
members = ["crates/keys", "bins/auth-prompts-fido2"]

[workspace.package]
edition = "2024"
rust-version = "1.99"
publish = false

[workspace.dependencies]
keys = { path = "crates/keys" }
libfido2-sys = "0.5.1"
libc = "0.2"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
base64 = "0.22"
zeroize = { version = "1", features = ["zeroize_derive"] }

# writing-rust strict-lints.toml, as a workspace table.
[workspace.lints.clippy]
pedantic = { level = "warn", priority = -1 }
# reason: fires on nearly every small, side-effect-free function; shared-devtools docs/measurements/2026-08-21-clippy-levels.md records it as corpus-wide noise
must_use_candidate = { level = "allow", priority = 0 }
undocumented_unsafe_blocks = { level = "warn", priority = 0 }

[profile.release]
strip = true
lto = true
```

`boot/crates/keys/Cargo.toml`:

```toml
[package]
name = "keys"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true
publish.workspace = true

[dependencies]
libfido2-sys.workspace = true
libc.workspace = true
serde.workspace = true
serde_json.workspace = true
base64.workspace = true
zeroize.workspace = true

[dev-dependencies]
proptest = { version = "1", default-features = false, features = ["std"] }

[lints]
workspace = true
```

`boot/bins/auth-prompts-fido2/Cargo.toml`:

```toml
[package]
name = "auth-prompts-fido2"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true
publish.workspace = true

[dependencies]
keys.workspace = true
libc.workspace = true
serde_json.workspace = true
zeroize.workspace = true
base64.workspace = true

[dev-dependencies]
libc.workspace = true
serde_json.workspace = true

[lints]
workspace = true
```

Stub `boot/crates/keys/src/lib.rs`:

```rust
//! Everything M4 knows about FIDO2 security keys.
```

Stub `boot/bins/auth-prompts-fido2/src/main.rs`:

```rust
//! auth-prompts-fido2: one key, one operation, JSON in and out.

fn main() {
    println!("{{\"version\": \"{}\"}}", env!("CARGO_PKG_VERSION"));
}
```

- [ ] **Step 3: Build** — `cd boot && cargo build --workspace`. Expected: builds, `Cargo.lock` created, `libfido2-sys` links (bindgen needs `clang` and `pkg-config`, both present; it also links `libcrypto` and `libz`, which libfido2 needs anyway).

- [ ] **Step 4: Makefile and .gitignore**

Append to `.gitignore`:

```text
boot/target/
bin/auth-prompts-fido2
```

In `Makefile`: extend `.PHONY` with `test-rust build-rust`; replace `gate` and `test`, add the two targets:

```make
gate: ## Lint + typecheck (strict): Python and Rust
 uv sync --quiet
 uvx ruff check
 uvx basedpyright
 cd boot && cargo fmt --check
 cd boot && cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

test: export OMARCHY_AUTH_PROMPTS_TEST := 1
test: test-py test-js test-shell test-rust ## All tests in test mode

test-rust: export OMARCHY_AUTH_PROMPTS_TEST := 1
test-rust: ## cargo test for the boot/ workspace (fake backend only)
 cd boot && cargo test --workspace --locked

build-rust: ## Release build; installs auth-prompts-fido2 into bin/
 cd boot && cargo build --workspace --locked --release
 install -m 0755 boot/target/release/auth-prompts-fido2 bin/auth-prompts-fido2
```

- [ ] **Step 5: Gate** — `make gate && make test` → PASS.

- [ ] **Step 6: Commit**

```bash
git add boot/mise.toml boot/rust-toolchain.toml boot/Cargo.toml boot/Cargo.lock boot/crates boot/bins Makefile .gitignore
git commit -m "M4: boot/ Rust workspace (keys, auth-prompts-fido2) and the gate"
```

---

#### Task 2: `rules.rs`: validated input, the assertion plan, exit codes (pure)

**Files:**

- Create: `boot/crates/keys/src/rules.rs`
- Modify: `boot/crates/keys/src/lib.rs` (add `pub mod rules;`)

**Interfaces:**

- Produces: `RP`; `RefuseReason(pub &'static str)`; `SlotParams { credential: Vec<u8>, salt: [u8; 32], client_pin_required: bool, up_required: bool, uv_required: Option<bool> }`; `parse_slot(&str) -> Result<SlotParams, RefuseReason>`; `parse_probe(&str) -> Result<Vec<u8>, RefuseReason>`; `Opt { Omit, False, True }`; `DeviceOptions { up, uv, client_pin }` with `Default` (true, false, false) and `from_pairs(&[(String, bool)])`; `Plan { up: Opt, uv: Opt, send_pin: bool, hmac: bool }`; `secret_plan(DeviceOptions, &SlotParams) -> Plan`; `probe_plan(DeviceOptions) -> Plan`; `exit_code_for_fido(i32) -> u8`.

- [ ] **Step 1: Write the failing tests** — the test module at the bottom of `rules.rs`: 15 unit tests plus 3 property tests (`proptest`: parsing arbitrary input never panics and never accepts an out-of-range credential; every valid credential round-trips; no plan ever sends `uv` to a key without it):

```rust
#[cfg(test)]
mod tests {
    use super::*;

    const SALT: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="; // 32 zero bytes
    fn slot_json(extra: &str) -> String {
        format!(
            r#"{{"rp":"io.systemd.cryptsetup","credential":"AQID","salt":"{SALT}","client_pin_required":true,"up_required":true{extra}}}"#
        )
    }

    #[test]
    fn parses_a_systemd_pin_slot() {
        let p = parse_slot(&slot_json(r#","uv_required":false"#)).expect("valid slot");
        assert_eq!(p.credential, vec![1, 2, 3]);
        assert_eq!(p.salt, [0u8; 32]);
        assert!(p.client_pin_required && p.up_required);
        assert_eq!(p.uv_required, Some(false));
    }

    #[test]
    fn uv_required_null_means_omit() {
        let p = parse_slot(&slot_json(r#","uv_required":null"#)).expect("valid slot");
        assert_eq!(p.uv_required, None);
        let dev = DeviceOptions {
            up: true,
            uv: true,
            client_pin: true,
        };
        assert_eq!(secret_plan(dev, &p).uv, Opt::Omit);
    }

    #[test]
    fn refuses_missing_fields_and_wrong_rp() {
        assert!(
            parse_slot(&slot_json("")).is_err(),
            "uv_required key must be present"
        );
        let wrong_rp =
            slot_json(r#","uv_required":null"#).replace("io.systemd.cryptsetup", "evil.example");
        assert!(parse_slot(&wrong_rp).is_err());
        let no_pin = r#"{"rp":"io.systemd.cryptsetup","credential":"AQID","salt":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","up_required":true,"uv_required":null}"#;
        assert!(parse_slot(no_pin).is_err());
    }

    #[test]
    fn rejects_noncanonical_base64() {
        for bad in ["AQ-D", "AQ ID", "AQID\n", "AQI"] {
            let j = slot_json(r#","uv_required":null"#)
                .replace("\"AQID\"", &format!("\"{}\"", bad.escape_default()));
            assert!(parse_slot(&j).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn refuses_salt_not_32_bytes_and_credential_bounds() {
        let short = base64::engine::general_purpose::STANDARD.encode([0u8; 31]);
        assert!(parse_slot(&slot_json(r#","uv_required":null"#).replace(SALT, &short)).is_err());
        let empty = slot_json(r#","uv_required":null"#).replace("\"AQID\"", "\"\"");
        assert!(parse_slot(&empty).is_err());
        let big = base64::engine::general_purpose::STANDARD.encode(vec![7u8; 1024]);
        assert!(parse_slot(&slot_json(r#","uv_required":null"#).replace("AQID", &big)).is_err());
    }

    #[test]
    fn device_option_defaults_follow_the_fido2_table() {
        assert_eq!(
            DeviceOptions::from_pairs(&[]),
            DeviceOptions {
                up: true,
                uv: false,
                client_pin: false
            }
        );
        let yk = DeviceOptions::from_pairs(&[
            ("rk".into(), true),
            ("up".into(), true),
            ("clientPin".into(), true),
        ]);
        assert_eq!(
            yk,
            DeviceOptions {
                up: true,
                uv: false,
                client_pin: true
            }
        );
    }

    #[test]
    fn secret_plan_matches_systemd() {
        let p = parse_slot(&slot_json(r#","uv_required":true"#)).expect("valid");
        let yk = DeviceOptions {
            up: true,
            uv: false,
            client_pin: true,
        };
        assert_eq!(
            secret_plan(yk, &p),
            Plan {
                clientdata_hash: [0; 32],
                up: Opt::True,
                uv: Opt::Omit,
                send_pin: true,
                hmac: true
            }
        );
        let bio = DeviceOptions {
            up: true,
            uv: true,
            client_pin: true,
        };
        assert_eq!(secret_plan(bio, &p).uv, Opt::True);
        let no_up = DeviceOptions {
            up: false,
            uv: false,
            client_pin: true,
        };
        assert_eq!(secret_plan(no_up, &p).up, Opt::Omit);
        let mut touchless = p;
        touchless.up_required = false;
        assert_eq!(secret_plan(yk, &touchless).up, Opt::False);
    }

    #[test]
    fn probe_plan_is_silent() {
        let yk = DeviceOptions {
            up: true,
            uv: false,
            client_pin: true,
        };
        assert_eq!(
            probe_plan(yk),
            Plan {
                clientdata_hash: [0; 32],
                up: Opt::False,
                uv: Opt::Omit,
                send_pin: false,
                hmac: false
            }
        );
        assert_eq!(probe_plan(DeviceOptions { up: false, ..yk }).up, Opt::Omit);
    }

    #[test]
    fn exit_codes() {
        use libfido2_sys as f;
        assert_eq!(exit_code_for_fido(f::FIDO_ERR_PIN_INVALID), 3);
        assert_eq!(exit_code_for_fido(f::FIDO_ERR_PIN_AUTH_BLOCKED), 4);
        assert_eq!(exit_code_for_fido(f::FIDO_ERR_UV_BLOCKED), 4);
        assert_eq!(exit_code_for_fido(f::FIDO_ERR_NO_CREDENTIALS), 5);
        assert_eq!(exit_code_for_fido(f::FIDO_ERR_ACTION_TIMEOUT), 6);
        assert_eq!(exit_code_for_fido(f::FIDO_ERR_PIN_BLOCKED), 7);
        assert_eq!(exit_code_for_fido(f::FIDO_ERR_PIN_REQUIRED), 8);
        assert_eq!(exit_code_for_fido(f::FIDO_ERR_UP_REQUIRED), 8);
        assert_eq!(exit_code_for_fido(f::FIDO_ERR_RX), 1);
    }

    #[test]
    fn refuses_unknown_fields_and_wrong_types() {
        let extra = slot_json(r#","uv_required":null,"extra":1"#);
        assert!(parse_slot(&extra).is_err(), "deny_unknown_fields");
        let uv_string = slot_json(r#","uv_required":"yes""#);
        assert!(parse_slot(&uv_string).is_err());
        let pin_string = slot_json(r#","uv_required":null"#).replace(
            r#""client_pin_required":true"#,
            r#""client_pin_required":"true""#,
        );
        assert!(parse_slot(&pin_string).is_err());
        assert!(parse_slot("not json").is_err());
        assert!(parse_slot("").is_err());
    }

    #[test]
    fn parse_probe_cases() {
        assert_eq!(
            parse_probe(r#"{"rp":"io.systemd.cryptsetup","credential":"AQID"}"#),
            Ok(vec![1, 2, 3])
        );
        assert!(parse_probe(r#"{"rp":"evil","credential":"AQID"}"#).is_err());
        assert!(parse_probe(r#"{"rp":"io.systemd.cryptsetup","credential":""}"#).is_err());
        assert!(parse_probe(r#"{"rp":"io.systemd.cryptsetup"}"#).is_err());
        assert!(
            parse_probe(r#"{"rp":"io.systemd.cryptsetup","credential":"AQID","salt":"x"}"#)
                .is_err()
        );
    }

    #[test]
    fn device_options_later_pairs_override_and_false_values_count() {
        let d = DeviceOptions::from_pairs(&[
            ("up".into(), false),
            ("uv".into(), true),
            ("clientPin".into(), false),
        ]);
        assert_eq!(
            d,
            DeviceOptions {
                up: false,
                uv: true,
                client_pin: false
            }
        );
    }

    #[test]
    fn secret_plan_without_pin_slot_sends_no_pin() {
        let mut p = parse_slot(&slot_json(r#","uv_required":null"#)).expect("valid");
        p.client_pin_required = false;
        assert!(!secret_plan(DeviceOptions::default(), &p).send_pin);
    }

    #[test]
    fn credential_bounds_are_inclusive() {
        let max = base64::engine::general_purpose::STANDARD.encode(vec![7u8; 1023]);
        assert!(parse_slot(&slot_json(r#","uv_required":null"#).replace("AQID", &max)).is_ok());
    }

    #[test]
    fn every_listed_error_has_its_code_and_others_are_1() {
        use libfido2_sys as f;
        for (e, want) in [
            (f::FIDO_OK, 1), // never passed in practice; not a success code here
            (f::FIDO_ERR_TX, 1),
            (f::FIDO_ERR_INVALID_ARGUMENT, 1),
            (f::FIDO_ERR_OPERATION_DENIED, 1),
            (0x7f, 1),
            (-99, 1),
        ] {
            assert_eq!(exit_code_for_fido(e), want, "error {e}");
        }
    }

    proptest::proptest! {
        /// Whatever arrives on stdin, parsing never panics, and anything accepted is in range.
        #[test]
        fn parse_slot_never_panics(s in ".{0,400}") {
            if let Ok(p) = parse_slot(&s) {
                proptest::prop_assert!(!p.credential.is_empty() && p.credential.len() <= 1023);
            }
        }

        #[test]
        fn accepted_credentials_round_trip(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 1..=1023)) {
            let c = base64::engine::general_purpose::STANDARD.encode(&bytes);
            let j = slot_json(r#","uv_required":null"#).replace("AQID", &c);
            proptest::prop_assert_eq!(parse_slot(&j).expect("valid").credential, bytes);
        }

        #[test]
        fn plan_never_sends_uv_to_a_key_without_uv(up in proptest::bool::ANY, req in proptest::option::of(proptest::bool::ANY), pin in proptest::bool::ANY) {
            let mut p = parse_slot(&slot_json(r#","uv_required":null"#)).expect("valid");
            p.uv_required = req;
            p.client_pin_required = pin;
            let plan = secret_plan(DeviceOptions { up, uv: false, client_pin: true }, &p);
            proptest::prop_assert_eq!(plan.uv, Opt::Omit);
            proptest::prop_assert_eq!(plan.send_pin, pin);
            proptest::prop_assert_eq!(plan.up == Opt::Omit, !up);
        }
    }
}
```

- [ ] **Step 2: Run** — `cd boot && cargo test -p keys rules` → compile errors (items undefined).

- [ ] **Step 3: Implement** — above the tests:

```rust
//! Pure rules: what input is acceptable and exactly which assertion to send. No I/O.
//!
//! The assertion mirrors systemd v261 `src/shared/libfido2-util.c`
//! (`fido2_use_hmac_hash_specific_token`, `fido2_is_cred_in_specific_token`).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;

pub const RP: &str = "io.systemd.cryptsetup";
/// The client data hash systemd's FIDO2 code sends: 32 zero bytes.
pub const CLIENTDATA_HASH: [u8; 32] = [0; 32];
const CRED_MAX: usize = 1023;

#[derive(Debug, PartialEq, Eq)]
pub struct RefuseReason(pub &'static str);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotParams {
    pub credential: Vec<u8>,
    pub salt: [u8; 32],
    pub client_pin_required: bool,
    pub up_required: bool,
    pub uv_required: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SlotIn {
    rp: String,
    credential: String,
    salt: String,
    client_pin_required: bool,
    up_required: bool,
    // Kept as a raw value so "key missing" (None, refused) differs from JSON null
    // (Some(Null): the token has no `fido2-uv-required` field).
    #[serde(default, deserialize_with = "present")]
    uv_required: Option<serde_json::Value>,
}

/// Any present value, JSON null included, becomes `Some` (serde's default maps null to `None`).
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<serde_json::Value>, D::Error> {
    serde_json::Value::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbeIn {
    rp: String,
    credential: String,
}

fn b64(s: &str) -> Result<Vec<u8>, RefuseReason> {
    // STANDARD requires canonical padding and rejects '-', '_', whitespace and newlines.
    STANDARD
        .decode(s)
        .map_err(|_| RefuseReason("not standard base64"))
}

fn credential(s: &str) -> Result<Vec<u8>, RefuseReason> {
    let c = b64(s)?;
    if c.is_empty() || c.len() > CRED_MAX {
        return Err(RefuseReason("credential id length"));
    }
    Ok(c)
}

fn check_rp(rp: &str) -> Result<(), RefuseReason> {
    if rp == RP {
        Ok(())
    } else {
        Err(RefuseReason("rp is not io.systemd.cryptsetup"))
    }
}

/// # Errors
/// Any field missing, of the wrong type, unknown, or out of range.
pub fn parse_slot(json: &str) -> Result<SlotParams, RefuseReason> {
    let i: SlotIn = serde_json::from_str(json).map_err(|_| RefuseReason("bad slot JSON"))?;
    check_rp(&i.rp)?;
    let salt: [u8; 32] = b64(&i.salt)?
        .try_into()
        .map_err(|_| RefuseReason("salt is not 32 bytes"))?;
    let uv_required = match i.uv_required {
        None => return Err(RefuseReason("uv_required missing")),
        Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Bool(b)) => Some(b),
        Some(_) => return Err(RefuseReason("uv_required is not a boolean or null")),
    };
    Ok(SlotParams {
        credential: credential(&i.credential)?,
        salt,
        client_pin_required: i.client_pin_required,
        up_required: i.up_required,
        uv_required,
    })
}

/// # Errors
/// Bad JSON, wrong rp, or a credential out of range.
pub fn parse_probe(json: &str) -> Result<Vec<u8>, RefuseReason> {
    let i: ProbeIn = serde_json::from_str(json).map_err(|_| RefuseReason("bad probe JSON"))?;
    check_rp(&i.rp)?;
    credential(&i.credential)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Opt {
    Omit,
    False,
    True,
}

impl Opt {
    fn from_bool(b: bool) -> Self {
        if b { Self::True } else { Self::False }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DeviceOptions {
    pub up: bool,
    pub uv: bool,
    pub client_pin: bool,
}

impl Default for DeviceOptions {
    /// FIDO2 spec table 5.4 defaults, as systemd's `verify_features`.
    fn default() -> Self {
        Self {
            up: true,
            uv: false,
            client_pin: false,
        }
    }
}

impl DeviceOptions {
    #[must_use]
    pub fn from_pairs(pairs: &[(String, bool)]) -> Self {
        let mut d = Self::default();
        for (name, value) in pairs {
            match name.as_str() {
                "up" => d.up = *value,
                "uv" => d.uv = *value,
                "clientPin" => d.client_pin = *value,
                _ => {}
            }
        }
        d
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Plan {
    /// systemd sends 32 zero bytes (`libfido2-util.c`); the hmac-secret doesn't depend on it, so
    /// only this field (recorded by the fake, asserted in tests) can catch a change.
    pub clientdata_hash: [u8; 32],
    pub up: Opt,
    pub uv: Opt,
    pub send_pin: bool,
    pub hmac: bool,
}

#[must_use]
pub fn secret_plan(dev: DeviceOptions, p: &SlotParams) -> Plan {
    Plan {
        clientdata_hash: CLIENTDATA_HASH,
        up: if dev.up {
            Opt::from_bool(p.up_required)
        } else {
            Opt::Omit
        },
        uv: match (dev.uv, p.uv_required) {
            (true, Some(req)) => Opt::from_bool(req),
            _ => Opt::Omit,
        },
        send_pin: p.client_pin_required,
        hmac: true,
    }
}

#[must_use]
pub fn probe_plan(dev: DeviceOptions) -> Plan {
    Plan {
        clientdata_hash: CLIENTDATA_HASH,
        up: if dev.up { Opt::False } else { Opt::Omit },
        uv: Opt::Omit,
        send_pin: false,
        hmac: false,
    }
}

#[must_use]
pub fn exit_code_for_fido(err: i32) -> u8 {
    use libfido2_sys as f;
    match err {
        f::FIDO_ERR_PIN_INVALID => 3,
        f::FIDO_ERR_PIN_AUTH_BLOCKED | f::FIDO_ERR_UV_BLOCKED => 4,
        f::FIDO_ERR_NO_CREDENTIALS => 5,
        f::FIDO_ERR_ACTION_TIMEOUT => 6,
        f::FIDO_ERR_PIN_BLOCKED => 7,
        f::FIDO_ERR_PIN_REQUIRED | f::FIDO_ERR_UP_REQUIRED => 8,
        _ => 1,
    }
}
```

- [ ] **Step 4: Check against systemd, then run** — read `src/shared/libfido2-util.c` at systemd tag `v261` (github.com/systemd/systemd; a copy may be at `/tmp/claude-1000/-home-ntw-machine-configuration-omarchy-main/cd7a34f2-2d6b-4bae-88e4-f1e144d7acaa/scratchpad/systemd-src/`): `verify_features` (defaults, lines ~172–215), `fido2_is_cred_in_specific_token` (~320–400), `fido2_use_hmac_hash_specific_token` (~420–620). Confirm each rule. Then `cargo test -p keys rules` → PASS.

- [ ] **Step 5: Gate and commit** — `make gate`;

```bash
git add boot/crates/keys/src/rules.rs boot/crates/keys/src/lib.rs
git commit -m "M4 keys: input rules, systemd's assertion plan, exit codes"
```

---

#### Task 3: `sysfs.rs`: which hidraw nodes are FIDO keys (no device opened)

**Files:**

- Create: `boot/crates/keys/src/sysfs.rs`
- Modify: `boot/crates/keys/src/lib.rs` (add `pub mod sysfs;`)

**Interfaces:**

- Produces: `SYSFS_HIDRAW`, `DEV_DIR`, `is_fido_node(&Path, &Path) -> bool`, `fido_nodes(&Path, &Path) -> Vec<PathBuf>` (sorted).

- [ ] **Step 1: Failing test** (bottom of `sysfs.rs`):

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn node(root: &Path, name: &str, descriptor: Option<&[u8]>) {
        let dir = root.join("sys").join(name).join("device");
        fs::create_dir_all(&dir).expect("mkdir");
        if let Some(d) = descriptor {
            fs::write(dir.join("report_descriptor"), d).expect("write");
        }
        fs::create_dir_all(root.join("dev")).expect("mkdir");
        fs::write(root.join("dev").join(name), b"").expect("touch");
    }

    #[test]
    fn skips_non_fido_and_unreadable() {
        let t = std::env::temp_dir().join(format!("keys-sysfs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&t);
        node(&t, "hidraw0", Some(&[0x05, 0x01, 0x09, 0x06])); // keyboard
        node(&t, "hidraw3", Some(&[0x06, 0xD0, 0xF1, 0x09, 0x01])); // FIDO
        node(&t, "hidraw5", None); // unreadable
        node(&t, "hidraw7", Some(&[0x00, 0x06, 0xD0, 0xF1])); // FIDO, not first item
        let found = fido_nodes(&t.join("sys"), &t.join("dev"));
        assert_eq!(found, vec![t.join("dev/hidraw3"), t.join("dev/hidraw7")]);
        assert!(!is_fido_node(&t.join("sys"), &t.join("dev/hidraw5")));
        fs::remove_dir_all(&t).expect("cleanup");
    }

    #[test]
    fn missing_root_and_non_hidraw_entries() {
        let t = std::env::temp_dir().join(format!("keys-sysfs2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&t);
        assert_eq!(
            fido_nodes(&t.join("nope"), &t.join("dev")),
            Vec::<PathBuf>::new()
        );
        node(&t, "hidraw1", Some(&[0x06, 0xD0, 0xF1]));
        node(&t, "uhid", Some(&[0x06, 0xD0, 0xF1])); // not a hidrawN name
        node(&t, "hidraw2", Some(&[0x06, 0xD0])); // truncated usage page
        assert_eq!(
            fido_nodes(&t.join("sys"), &t.join("dev")),
            vec![t.join("dev/hidraw1")]
        );
        assert!(!is_fido_node(&t.join("sys"), Path::new("/")));
        fs::remove_dir_all(&t).expect("cleanup");
    }
}
```

- [ ] **Step 2: Run** — `cargo test -p keys sysfs` → compile failure.

- [ ] **Step 3: Implement**:

```rust
//! FIDO hidraw nodes from sysfs. Reads the kernel-cached HID report descriptor, which is
//! world-readable; never opens /dev/hidrawN (that is what wedges keys: plans/device-contention.md).

use std::path::{Path, PathBuf};

pub const SYSFS_HIDRAW: &str = "/sys/class/hidraw";
pub const DEV_DIR: &str = "/dev";
const FIDO_USAGE_PAGE: [u8; 3] = [0x06, 0xD0, 0xF1];

#[must_use]
pub fn is_fido_node(sysfs_hidraw: &Path, dev_path: &Path) -> bool {
    let Some(name) = dev_path.file_name() else {
        return false;
    };
    std::fs::read(sysfs_hidraw.join(name).join("device/report_descriptor")).is_ok_and(|d| {
        d.windows(FIDO_USAGE_PAGE.len())
            .any(|w| w == FIDO_USAGE_PAGE)
    })
}

#[must_use]
pub fn fido_nodes(sysfs_hidraw: &Path, dev_dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(sysfs_hidraw) else {
        return Vec::new();
    };
    let mut nodes: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| dev_dir.join(e.file_name()))
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("hidraw"))
        })
        .filter(|p| is_fido_node(sysfs_hidraw, p))
        .collect();
    nodes.sort();
    nodes
}
```

- [ ] **Step 4: Run** → PASS; `make gate`.

- [ ] **Step 5: Commit**

```bash
git add boot/crates/keys/src/sysfs.rs boot/crates/keys/src/lib.rs
git commit -m "M4 keys: FIDO hidraw discovery from sysfs only"
```

---

### Phase 1B: the libfido2 wrapper and the helper binary (Tasks 4–5)

The one `unsafe` module (`ffi.rs`) is here: review it hardest. Tests use the fake backend only. Ends with the adversarial review, a merge, and a stop.

#### Task 4: `Info`/`KeyError`, the libfido2 wrapper, and the fake backend

**Files:**

- Modify: `boot/crates/keys/src/lib.rs` (full content below)
- Create: `boot/crates/keys/src/ffi.rs`, `boot/crates/keys/src/backend.rs`

**Interfaces:**

- Consumes: `rules::{Opt, Plan, SlotParams, DeviceOptions, RP, secret_plan, probe_plan, exit_code_for_fido}` (Task 2).
- Produces: `keys::classify(i32, bool) -> Result<(), KeyError>`; `keys::Info { path, aaguid, fw, pin_retries: Option<i32>, uv_retries: Option<i32>, client_pin: Option<bool>, bio: bool }` (`Serialize`) with `Info::from_parts`; `keys::KeyError { Fido(i32), Deadline, Cancelled, NotFound, Refused(&'static str) }` with `exit_code()` and `text()`; `trait Backend { info, probe, secret }`; `RealBackend { timeout_ms, cancel }`; `FakeBackend::open(&Path, i32, &'static AtomicBool)` and `calls()`; `backend_from_env(i32, &'static AtomicBool) -> Result<Box<dyn Backend>, KeyError>` and its testable core `backend_for(test_mode: bool, fake: Option<&Path>, i32, &'static AtomicBool)`; `backend::{TEST_VAR, FAKE_VAR}`.

The fake's file (tests write it and read it back; the timing tests allow generous margins because omarchy-main often runs at load 6–11):

```json
{
  "devices": {
    "/dev/hidraw9": {
      "aaguid": "ff4dac45ede84ec2aced2c9ebf1bc0f3", "fw": 328707,
      "options": [["rk", true], ["up", true], ["clientPin", true]],
      "pin_retries": 8, "uv_retries": null, "pin": "1234",
      "credentials": {"AQID": "<base64 of the 32-byte secret>"},
      "hang": false, "hold_ms": 0
    }
  },
  "calls": []
}
```

`hang`: waits until SIGTERM (pending) or the deadline; `hang_forever`: ignores its timeout and waits only for a cancel (the hard deadline's first stage); the device's **lock is a real exclusive `flock`** on a file next to the fake, retried until the deadline like libfido2's, and `hold_ms` keeps it held while the operation "runs", so two callers genuinely contend; device state is read only **after** the lock is taken, and every write (PIN counter, recorded calls) is a load-change-store under one file-wide lock, so no caller acts on or writes back stale state; every write replaces the file atomically (sibling file, then rename), so a reader that takes no lock still never sees a half-written file; `stuck_open`: models `fido_dev_open` stuck in its flock retries (ignores cancel and timeout; only the binary's hard deadline ends it); wrong PIN decrements and writes back, right PIN resets to 8, `pin_retries <= 0` → `PIN_BLOCKED`; every `probe`/`secret` appends `{op, path, plan}` (the plan, client data hash included, from `rules`, so recorded inputs are what the real backend sends); never records PIN or secret bytes.

- [ ] **Step 1: Failing tests.** `lib.rs` tests:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_maps_transport_and_cancel_to_exit_6() {
        assert_eq!(classify(libfido2_sys::FIDO_OK, false), Ok(()));
        assert_eq!(
            classify(libfido2_sys::FIDO_ERR_RX, false),
            Err(KeyError::Deadline)
        );
        assert_eq!(
            classify(libfido2_sys::FIDO_ERR_TX, false),
            Err(KeyError::Deadline)
        );
        assert_eq!(
            classify(libfido2_sys::FIDO_OK, true),
            Err(KeyError::Cancelled)
        );
        assert_eq!(
            classify(libfido2_sys::FIDO_ERR_RX, true),
            Err(KeyError::Cancelled)
        );
        assert_eq!(
            classify(libfido2_sys::FIDO_ERR_PIN_INVALID, false).map_err(|e| e.exit_code()),
            Err(3)
        );
        assert_eq!(
            classify(libfido2_sys::FIDO_ERR_RX, false).map_err(|e| e.exit_code()),
            Err(6)
        );
    }

    #[test]
    fn info_from_parts_tristates() {
        let opts = vec![("rk".to_owned(), true), ("clientPin".to_owned(), false)];
        let i = Info::from_parts("/dev/hidraw3", &[0xff, 0x0a], 7, &opts, Some(8), None);
        assert_eq!(i.aaguid, "ff0a");
        assert_eq!(i.client_pin, Some(false));
        assert!(!i.bio);
        let none = Info::from_parts("/dev/hidraw3", &[], 0, &[], None, None);
        assert_eq!(none.client_pin, None);
    }

    #[test]
    fn exit_codes_for_our_errors() {
        assert_eq!(KeyError::Deadline.exit_code(), 6);
        assert_eq!(KeyError::Cancelled.exit_code(), 6);
        assert_eq!(KeyError::NotFound.exit_code(), 1);
        assert_eq!(KeyError::Refused("x").exit_code(), 2);
    }

    #[test]
    fn aaguid_is_32_lowercase_hex() {
        let bytes: Vec<u8> = (0xf0..=0xff).collect();
        let i = Info::from_parts("/dev/hidraw3", &bytes, 0, &[], None, None);
        assert_eq!(i.aaguid, "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    }

    #[test]
    fn bio_only_when_enrolled() {
        let enrolled = [("bioEnroll".to_owned(), true)];
        let unenrolled = [("bioEnroll".to_owned(), false)];
        assert!(Info::from_parts("p", &[], 0, &enrolled, None, None).bio);
        assert!(!Info::from_parts("p", &[], 0, &unenrolled, None, None).bio);
    }

    #[test]
    fn info_serialises_nulls_explicitly() {
        let v = serde_json::to_value(Info::from_parts("p", &[], 0, &[], None, None)).expect("json");
        assert_eq!(v["pin_retries"], serde_json::Value::Null);
        assert_eq!(v["client_pin"], serde_json::Value::Null);
        assert!(v.as_object().is_some_and(|o| o.contains_key("uv_retries")));
    }

    #[test]
    fn error_text_never_carries_data() {
        for e in [
            KeyError::Fido(49),
            KeyError::Deadline,
            KeyError::Cancelled,
            KeyError::NotFound,
            KeyError::Refused("x"),
        ] {
            assert!(e.text().len() < 64, "{e:?}");
        }
    }
}
```

`backend.rs` tests:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::parse_slot;

    static NO_CANCEL: AtomicBool = AtomicBool::new(false);
    const SECRET: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="; // bytes 0..32

    fn body(retries: i32) -> String {
        format!(
            r#"{{"devices":{{"/dev/hidraw9":{{"aaguid":"ff4dac45ede84ec2aced2c9ebf1bc0f3","fw":328707,
          "options":[["rk",true],["up",true],["clientPin",true]],"pin_retries":{retries},"uv_retries":null,
          "pin":"1234","credentials":{{"AQID":"{SECRET}"}},"hang":false}}}},"calls":[]}}"#
        )
    }

    fn fake(tag: &str, body: &str) -> FakeBackend {
        let d = std::env::temp_dir().join(format!("keys-fake-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("mkdir");
        let f = d.join("fake.json");
        std::fs::write(&f, body).expect("write fake");
        FakeBackend::open(&f, 300, &NO_CANCEL).expect("open fake")
    }

    fn slot() -> SlotParams {
        parse_slot(r#"{"rp":"io.systemd.cryptsetup","credential":"AQID","salt":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","client_pin_required":true,"up_required":true,"uv_required":null}"#)
            .expect("slot")
    }

    #[test]
    fn info_reports_tristates_and_nulls() {
        let i = fake("info", &body(8)).info("/dev/hidraw9").expect("info");
        assert_eq!(
            (i.pin_retries, i.uv_retries, i.client_pin, i.bio),
            (Some(8), None, Some(true), false)
        );
        assert_eq!(i.aaguid, "ff4dac45ede84ec2aced2c9ebf1bc0f3");
    }

    #[test]
    fn wrong_pin_decrements_and_right_pin_resets() {
        let b = fake("pin", &body(8));
        assert_eq!(
            b.secret("/dev/hidraw9", &slot(), Some(b"0000")).map(|_| ()),
            Err(KeyError::Fido(libfido2_sys::FIDO_ERR_PIN_INVALID))
        );
        assert_eq!(b.info("/dev/hidraw9").expect("info").pin_retries, Some(7));
        let s = b
            .secret("/dev/hidraw9", &slot(), Some(b"1234"))
            .expect("secret");
        assert_eq!(s[31], 31);
        assert_eq!(b.info("/dev/hidraw9").expect("info").pin_retries, Some(8));
    }

    #[test]
    fn records_the_assertion_inputs() {
        let b = fake("rec", &body(8));
        b.secret("/dev/hidraw9", &slot(), Some(b"1234"))
            .expect("secret");
        let calls = b.calls().expect("calls");
        let last = calls.last().expect("one call");
        assert_eq!(
            last["plan"],
            json!({"clientdata_hash": "0000000000000000000000000000000000000000000000000000000000000000", "up": "True", "uv": "Omit", "send_pin": true, "hmac": true})
        );
        // What the assertion code would send, not a constant: 32 zero bytes, as systemd.
        assert_eq!(last["plan"]["clientdata_hash"], "0".repeat(64));
    }

    #[test]
    fn probe_present_absent_and_missing_device() {
        let b = fake("probe", &body(8));
        assert_eq!(b.probe("/dev/hidraw9", &[1, 2, 3]), Ok(true));
        assert_eq!(b.probe("/dev/hidraw9", &[9]), Ok(false));
        assert_eq!(b.probe("/dev/hidraw4", &[1]), Err(KeyError::NotFound));
        let last = b.calls().expect("calls");
        assert_eq!(
            last[0]["plan"],
            json!({"clientdata_hash": "0000000000000000000000000000000000000000000000000000000000000000", "up": "False", "uv": "Omit", "send_pin": false, "hmac": false})
        );
    }

    #[test]
    fn blocked_pin_is_reported_not_decremented_below_zero() {
        let b = fake("blocked", &body(0));
        assert_eq!(
            b.secret("/dev/hidraw9", &slot(), Some(b"1234")).map(|_| ()),
            Err(KeyError::Fido(libfido2_sys::FIDO_ERR_PIN_BLOCKED))
        );
    }

    #[test]
    fn test_mode_never_falls_back_to_the_real_backend() {
        assert!(matches!(
            backend_for(true, None, 100, &NO_CANCEL),
            Err(KeyError::NotFound)
        ));
        let missing = std::env::temp_dir().join("keys-no-such-fake.json");
        assert!(matches!(
            backend_for(true, Some(&missing), 100, &NO_CANCEL),
            Err(KeyError::NotFound)
        ));
    }

    #[test]
    fn concurrent_wrong_pins_are_all_counted() {
        static NO: AtomicBool = AtomicBool::new(false);
        let b = fake(
            "concurrent",
            &body(8).replace(r#""hang":false"#, r#""hang":false,"hold_ms":100"#),
        );
        let threads: Vec<_> = (0..3)
            .map(|_| {
                let file = b.file.clone();
                std::thread::spawn(move || {
                    FakeBackend::open(&file, 5000, &NO)
                        .expect("open")
                        .secret("/dev/hidraw9", &slot(), Some(b"0000"))
                        .map(|_| ())
                })
            })
            .collect();
        for t in threads {
            assert_eq!(
                t.join().expect("join"),
                Err(KeyError::Fido(libfido2_sys::FIDO_ERR_PIN_INVALID))
            );
        }
        assert_eq!(
            b.info("/dev/hidraw9").expect("info").pin_retries,
            Some(5),
            "8 - 3: no lost update"
        );
        assert_eq!(
            b.calls().expect("calls").len(),
            3,
            "every secret call recorded (info records nothing)"
        );
    }

    #[test]
    fn readers_never_see_a_partial_file() {
        let b = fake("atomic", &body(8));
        let file = b.file.clone();
        let writer = std::thread::spawn(move || {
            static NO: AtomicBool = AtomicBool::new(false);
            let w = FakeBackend::open(&file, 5000, &NO).expect("open");
            for _ in 0..200 {
                w.probe("/dev/hidraw9", &[1, 2, 3]).expect("probe");
            }
        });
        let mut reads = 0;
        while !writer.is_finished() {
            let text = std::fs::read_to_string(&b.file).expect("read");
            serde_json::from_str::<Value>(&text).expect("always complete JSON");
            reads += 1;
        }
        writer.join().expect("join");
        assert!(reads > 0);
        assert_eq!(b.calls().expect("calls").len(), 200);
    }

    #[test]
    fn a_cancel_before_any_device_work_does_none() {
        static CANCELLED: AtomicBool = AtomicBool::new(true);
        let d = std::env::temp_dir().join(format!("keys-fake-precancel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("mkdir");
        let f = d.join("fake.json");
        std::fs::write(&f, body(8)).expect("write");
        let b = FakeBackend::open(&f, 5000, &CANCELLED).expect("open");
        assert_eq!(
            b.secret("/dev/hidraw9", &slot(), Some(b"0000")).map(|_| ()),
            Err(KeyError::Cancelled)
        );
        let after: Value =
            serde_json::from_str(&std::fs::read_to_string(&f).expect("read")).expect("json");
        assert_eq!(
            after["devices"]["/dev/hidraw9"]["pin_retries"], 8,
            "no PIN try spent"
        );
        assert_eq!(after["calls"], json!([]), "nothing sent");
    }

    #[test]
    fn hang_ends_on_cancel_and_on_deadline() {
        static CANCELLED: AtomicBool = AtomicBool::new(true);
        let hang = body(8).replace(r#""hang":false"#, r#""hang":true"#);
        let d = std::env::temp_dir().join(format!("keys-fake-hang-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("mkdir");
        let f = d.join("fake.json");
        std::fs::write(&f, &hang).expect("write");
        let cancelled = FakeBackend::open(&f, 5000, &CANCELLED).expect("open");
        assert_eq!(cancelled.info("/dev/hidraw9"), Err(KeyError::Cancelled));
        let timed = FakeBackend::open(&f, 50, &NO_CANCEL).expect("open");
        assert_eq!(timed.info("/dev/hidraw9"), Err(KeyError::Deadline));
    }

    #[test]
    fn a_second_caller_waits_for_the_lock_then_times_out_and_a_later_call_works() {
        static NO: AtomicBool = AtomicBool::new(false);
        let slow = fake(
            "contend",
            &body(8).replace(r#""hang":false"#, r#""hang":false,"hold_ms":600"#),
        );
        let file = slow.file.clone();
        let holder = std::thread::spawn(move || {
            FakeBackend::open(&file, 5000, &NO)
                .expect("open")
                .info("/dev/hidraw9")
                .map(|_| ())
        });
        std::thread::sleep(Duration::from_millis(150));
        let impatient = FakeBackend::open(&slow.file, 100, &NO).expect("open");
        assert_eq!(
            impatient.info("/dev/hidraw9").map(|_| ()),
            Err(KeyError::Deadline)
        );
        assert_eq!(holder.join().expect("join"), Ok(()));
        let after = FakeBackend::open(&slow.file, 2000, &NO).expect("open");
        assert_eq!(
            after.info("/dev/hidraw9").map(|i| i.pin_retries),
            Ok(Some(8)),
            "lock released after the holder finished"
        );
    }

    #[test]
    fn uv_capable_key_gets_uv_when_the_slot_says_so() {
        let bio = body(8).replace(r#"["clientPin",true]"#, r#"["clientPin",true],["uv",true]"#);
        let b = fake("uv", &bio);
        let mut p = slot();
        p.uv_required = Some(true);
        b.secret("/dev/hidraw9", &p, Some(b"1234")).expect("secret");
        let calls = b.calls().expect("calls");
        assert_eq!(calls[0]["plan"]["uv"], "True");
    }

    #[test]
    fn secret_without_pin_on_a_pin_slot_is_pin_required() {
        let b = fake("nopin", &body(8));
        assert_eq!(
            b.secret("/dev/hidraw9", &slot(), None).map(|_| ()),
            Err(KeyError::Fido(libfido2_sys::FIDO_ERR_PIN_REQUIRED))
        );
        assert_eq!(
            b.info("/dev/hidraw9").expect("info").pin_retries,
            Some(8),
            "no try spent"
        );
    }

    #[test]
    fn fake_never_records_pin_or_secret() {
        let b = fake("norecord", &body(8));
        b.secret("/dev/hidraw9", &slot(), Some(b"1234"))
            .expect("secret");
        let text = serde_json::to_string(&b.calls().expect("calls")).expect("json");
        assert!(!text.contains("1234") && !text.contains(SECRET));
    }
}
```

- [ ] **Step 2: Run** — `cargo test -p keys` → compile failure.

- [ ] **Step 3: `lib.rs`**:

```rust
//! Everything M4 knows about FIDO2 security keys: which hidraw nodes are keys (sysfs only), the
//! exact assertion systemd uses for LUKS2 FIDO2 slots, and a backend that runs it.

pub mod backend;
mod ffi;
pub mod rules;
pub mod sysfs;

pub use backend::{Backend, FakeBackend, RealBackend, backend_from_env};

use serde::Serialize;
use std::fmt::Write as _;

/// What `fido2-token -I` tells `keys.py` today, as one object.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Info {
    pub path: String,
    /// 32 lowercase hex digits, no dashes (as `~/.ssh/yubikey-aaguids`).
    pub aaguid: String,
    pub fw: u64,
    /// `None` when the key doesn't answer getPinRetries (`fido2-token` prints `undefined`).
    pub pin_retries: Option<i32>,
    /// `None` on keys without built-in user verification.
    pub uv_retries: Option<i32>,
    /// `clientPin` option: `Some(true)` set, `Some(false)` supported but unset, `None` absent.
    pub client_pin: Option<bool>,
    /// `bioEnroll` option present and true.
    pub bio: bool,
}

impl Info {
    /// Builds an `Info` from getInfo's option pairs and the two retry counts.
    #[must_use]
    pub fn from_parts(
        path: &str,
        aaguid: &[u8],
        fw: u64,
        options: &[(String, bool)],
        pin_retries: Option<i32>,
        uv_retries: Option<i32>,
    ) -> Self {
        let find = |name: &str| options.iter().find(|(n, _)| n == name).map(|(_, v)| *v);
        Self {
            path: path.to_owned(),
            aaguid: aaguid.iter().fold(String::with_capacity(32), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            }),
            fw,
            pin_retries,
            uv_retries,
            client_pin: find("clientPin"),
            bio: find("bioEnroll") == Some(true),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum KeyError {
    /// A libfido2 error code.
    Fido(i32),
    /// Our deadline passed (a device that never answered, or a lock we couldn't get).
    Deadline,
    /// SIGTERM arrived during the wait; the key was told to stop.
    Cancelled,
    /// No such device (or, in test mode, no fake configured).
    NotFound,
    /// Input refused before anything was sent to the key.
    Refused(&'static str),
}

impl KeyError {
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Fido(e) => rules::exit_code_for_fido(*e),
            Self::Deadline | Self::Cancelled => 6,
            Self::NotFound => 1,
            Self::Refused(_) => 2,
        }
    }

    #[must_use]
    pub fn text(&self) -> String {
        match self {
            Self::Fido(e) => format!("libfido2 error {e}"),
            Self::Deadline => "timed out".to_owned(),
            Self::Cancelled => "cancelled".to_owned(),
            Self::NotFound => "no such device".to_owned(),
            Self::Refused(why) => format!("refused: {why}"),
        }
    }
}

/// How a libfido2 return code ends an operation. A cancel request wins; a host-side transport
/// failure (`FIDO_ERR_TX`/`FIDO_ERR_RX`: libfido2's own receive timeout, an interrupted wait, a key
/// that stopped answering) is a deadline, so the caller cancels the outstanding transaction and
/// exits 6, never 1 or 0.
///
/// # Errors
/// Anything but `FIDO_OK` with no cancel pending.
pub fn classify(r: i32, cancelled: bool) -> Result<(), KeyError> {
    if cancelled {
        return Err(KeyError::Cancelled);
    }
    match r {
        libfido2_sys::FIDO_OK => Ok(()),
        libfido2_sys::FIDO_ERR_TX | libfido2_sys::FIDO_ERR_RX => Err(KeyError::Deadline),
        e => Err(KeyError::Fido(e)),
    }
}
```

- [ ] **Step 4: `ffi.rs`** — the only `unsafe` in the crate; every block has a `// SAFETY:` comment (clippy's `undocumented_unsafe_blocks` needs the exact `SAFETY:` prefix). Names are the bindgen ones (verified: `fido_opt_t_FIDO_OPT_*`, `fido_sigset_t = sigset_t`, `FIDO_DISABLE_U2F_FALLBACK = 2`, `FIDO_EXT_HMAC_SECRET = 1`). The PIN goes to libfido2 as a NUL-terminated `Zeroizing<Vec<u8>>` (a `CString` can't be zeroized). Timeout and sigmask are set before `fido_dev_open`. Every call ends through `finish()` (cancel or transport failure → `CTAPHID_CANCEL`, exit 6). `info()` asks both retry counts as `fido2-token -I` does. Its pure parts have unit tests at the bottom (option mapping; a NUL path refused before libfido2 is called; a pending cancel stops `open` before anything happens); its device paths are exercised only by the laptop proof (Task 7). No test opens a device.

```rust
//! Safe wrapper over libfido2-sys: one open device, getInfo, retry counts, one assertion, cancel.
//! The only `unsafe` code in the workspace.

use crate::rules::{Opt, Plan, RP};
use crate::{Info, KeyError};
use libfido2_sys as f;
use std::ffi::{CStr, CString};
use std::sync::Once;
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroizing;

static INIT: Once = Once::new();

fn init() {
    INIT.call_once(|| {
        // SAFETY: fido_init only sets library-global flags; `Once` guarantees one call before any
        // other libfido2 call in this process.
        unsafe { f::fido_init(f::FIDO_DISABLE_U2F_FALLBACK) };
    });
}

/// Whether a SIGTERM is pending (blocked, not yet delivered). The test-mode fake polls this while
/// it pretends to wait, as a real device wait would be interrupted by it.
pub(crate) fn sigterm_pending() -> bool {
    // SAFETY: sigset_t is plain data, fully written by sigpending before sigismember reads it.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigpending(&raw mut set) == 0 && libc::sigismember(&raw const set, libc::SIGTERM) == 1
    }
}

fn check(r: i32) -> Result<(), KeyError> {
    if r == f::FIDO_OK {
        Ok(())
    } else {
        Err(KeyError::Fido(r))
    }
}

fn opt(o: Opt) -> f::fido_opt_t {
    match o {
        Opt::Omit => f::fido_opt_t_FIDO_OPT_OMIT,
        Opt::False => f::fido_opt_t_FIDO_OPT_FALSE,
        Opt::True => f::fido_opt_t_FIDO_OPT_TRUE,
    }
}

/// getInfo's option pairs, aaguid bytes and firmware version.
type CborInfo = (Vec<(String, bool)>, Vec<u8>, u64);

/// An open FIDO2 device. libfido2 holds an exclusive `flock` on the node while it is open.
pub struct Device {
    dev: *mut f::fido_dev_t,
    path: String,
    cancel: &'static AtomicBool,
}

impl Device {
    /// Opens `path` with `timeout_ms` already set, so the open's own exchange with the key is
    /// bounded too. (The flock retries inside `fido_dev_open` are not; the binary's hard deadline,
    /// `SIGALRM`, covers those.)
    ///
    /// # Errors
    /// Open, timeout or sigmask setup failed, or a cancel was requested.
    pub fn open(
        path: &str,
        timeout_ms: i32,
        cancel: &'static AtomicBool,
    ) -> Result<Self, KeyError> {
        // A cancel requested before we got here (SIGTERM pending, or the flag): don't open.
        if cancel.load(Ordering::SeqCst) || sigterm_pending() {
            return Err(KeyError::Cancelled);
        }
        init();
        let c = CString::new(path).map_err(|_| KeyError::Refused("path contains NUL"))?;
        // SAFETY: fido_dev_new has no preconditions; a null result is checked right below.
        let dev = unsafe { f::fido_dev_new() };
        if dev.is_null() {
            return Err(KeyError::Fido(f::FIDO_ERR_INTERNAL));
        }
        // From here on `Drop` closes and frees `dev`, on every path.
        let me = Self {
            dev,
            path: path.to_owned(),
            cancel,
        };
        // The timeout first: libfido2 stores it in the handle (no precondition) and uses it for
        // the open's own CTAPHID_INIT exchange.
        // SAFETY: `me.dev` is a live handle; the timeout is a plain integer in milliseconds.
        check(unsafe { f::fido_dev_set_timeout(me.dev, timeout_ms) })?;
        // SAFETY: `me.dev` is a live handle from fido_dev_new; `c` is NUL-terminated and outlives
        // the call.
        let r = unsafe { f::fido_dev_open(me.dev, c.as_ptr()) };
        me.finish(r)?;
        // The sigmask only **after** open: libfido2 1.17 `fido_dev_set_sigmask` returns
        // FIDO_ERR_INVALID_ARGUMENT while the handle has no io_handle (dev.c). During the open
        // itself SIGTERM stays blocked; a pending one is caught by `finish` above.
        me.unblock_sigterm_during_waits()?;
        Ok(me)
    }

    /// Device waits (ppoll) run with the thread's mask minus SIGTERM, so SIGTERM interrupts them;
    /// everywhere else SIGTERM stays blocked (main blocks it before anything else).
    fn unblock_sigterm_during_waits(&self) -> Result<(), KeyError> {
        // SAFETY: sigset_t is plain old data; it is fully written by pthread_sigmask before use.
        let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
        // SAFETY: a null new-set only reads the current mask into `set`, a valid writable sigset_t.
        let r = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &raw mut set) };
        if r != 0 {
            return Err(KeyError::Fido(f::FIDO_ERR_INTERNAL));
        }
        // SAFETY: `set` was initialised by pthread_sigmask above; SIGTERM is a valid signal number.
        unsafe { libc::sigdelset(&raw mut set, libc::SIGTERM) };
        // SAFETY: libfido2's fido_sigset_t is the platform sigset_t (bindgen alias); libfido2 copies
        // the set into the device handle, so `set` only has to live across this call.
        check(unsafe { f::fido_dev_set_sigmask(self.dev, std::ptr::from_ref(&set).cast()) })
    }

    /// Ends every libfido2 call the same way: a cancel request (flag or pending SIGTERM) or a
    /// transport failure sends `CTAPHID_CANCEL` first, so nothing stays outstanding on the key.
    fn finish(&self, r: i32) -> Result<(), KeyError> {
        let cancelled = self.cancel.load(Ordering::SeqCst) || sigterm_pending();
        let out = crate::classify(r, cancelled);
        if matches!(out, Err(KeyError::Cancelled | KeyError::Deadline)) {
            self.cancel();
        }
        out
    }

    /// Sends `CTAPHID_CANCEL` so the key stops waiting for a touch.
    pub fn cancel(&self) {
        // SAFETY: `self.dev` is open; fido_dev_cancel is valid between or after operations.
        unsafe { f::fido_dev_cancel(self.dev) };
    }

    /// getInfo option pairs, aaguid bytes and firmware version.
    fn cbor_info(&self) -> Result<CborInfo, KeyError> {
        // SAFETY: fido_cbor_info_new has no preconditions; null is checked below.
        let mut ci = unsafe { f::fido_cbor_info_new() };
        if ci.is_null() {
            return Err(KeyError::Fido(f::FIDO_ERR_INTERNAL));
        }
        let out = (|| {
            // SAFETY: `self.dev` is open and `ci` is a live info object.
            self.finish(unsafe { f::fido_dev_get_cbor_info(self.dev, ci) })?;
            // SAFETY: `ci` was filled above; the three accessors return arrays of `len` entries
            // owned by `ci`, valid until it is freed after this closure.
            let (names, values, len) = unsafe {
                (
                    f::fido_cbor_info_options_name_ptr(ci),
                    f::fido_cbor_info_options_value_ptr(ci),
                    f::fido_cbor_info_options_len(ci),
                )
            };
            let mut options = Vec::with_capacity(len);
            for i in 0..len {
                // SAFETY: i < len, and both arrays hold `len` entries; each name is a
                // NUL-terminated string owned by `ci`.
                let (name, value) = unsafe { (CStr::from_ptr(*names.add(i)), *values.add(i)) };
                options.push((name.to_string_lossy().into_owned(), value));
            }
            // SAFETY: `ci` was filled above; the pointer covers `aaguid_len` bytes owned by `ci`.
            let aaguid = unsafe {
                let p = f::fido_cbor_info_aaguid_ptr(ci);
                let n = f::fido_cbor_info_aaguid_len(ci);
                if p.is_null() {
                    Vec::new()
                } else {
                    std::slice::from_raw_parts(p, n).to_vec()
                }
            };
            // SAFETY: `ci` was filled above; fwversion reads a plain integer field.
            let fw = unsafe { f::fido_cbor_info_fwversion(ci) };
            Ok((options, aaguid, fw))
        })();
        // SAFETY: `ci` came from fido_cbor_info_new and is freed exactly once, here.
        unsafe { f::fido_cbor_info_free(&raw mut ci) };
        out
    }

    /// The device's getInfo options (for `rules::DeviceOptions`).
    ///
    /// # Errors
    /// getInfo failed.
    pub fn options(&self) -> Result<Vec<(String, bool)>, KeyError> {
        self.cbor_info().map(|(o, _, _)| o)
    }

    /// A retry count: `Some(n)`; `None` when the key answers with a CTAP error (no such count,
    /// what `fido2-token -I` prints as `undefined`). A cancel or a transport failure is an error,
    /// never `None`.
    fn retry(&self, uv: bool) -> Result<Option<i32>, KeyError> {
        let mut n: i32 = 0;
        // SAFETY: `self.dev` is open and `n` is a valid writable int.
        let r = unsafe {
            if uv {
                f::fido_dev_get_uv_retry_count(self.dev, &raw mut n)
            } else {
                f::fido_dev_get_retry_count(self.dev, &raw mut n)
            }
        };
        match self.finish(r) {
            Ok(()) => Ok(Some(n)),
            Err(e @ (KeyError::Cancelled | KeyError::Deadline)) => Err(e),
            Err(_) => Ok(None),
        }
    }

    /// The same reads `fido2-token -I` makes: getInfo, then PIN and UV retry counts.
    ///
    /// # Errors
    /// getInfo failed, or any read was cancelled or timed out (a CTAP error on a retry count only
    /// makes that count `None`).
    pub fn info(&self) -> Result<Info, KeyError> {
        let (options, aaguid, fw) = self.cbor_info()?;
        // Both counts are always asked, as `fido2-token -I` does; a key without built-in UV
        // answers the second with an error, which becomes `None` ("undefined").
        Ok(Info::from_parts(
            &self.path,
            &aaguid,
            fw,
            &options,
            self.retry(false)?,
            self.retry(true)?,
        ))
    }

    /// Runs `plan` against `credential`. Returns the hmac-secret when `plan.hmac`, else `None`.
    ///
    /// # Errors
    /// Any libfido2 error, a cancel, or a secret that isn't 32 bytes.
    pub fn assert(
        &self,
        plan: Plan,
        credential: &[u8],
        salt: Option<&[u8; 32]>,
        pin: Option<&[u8]>,
    ) -> Result<Option<Zeroizing<[u8; 32]>>, KeyError> {
        let rp = CString::new(RP).map_err(|_| KeyError::Refused("rp"))?;
        // The PIN as a NUL-terminated byte buffer that is wiped on drop (CString can't be).
        let pin_c: Option<Zeroizing<Vec<u8>>> = match (plan.send_pin, pin) {
            (true, Some(p)) => {
                if p.contains(&0) {
                    return Err(KeyError::Refused("PIN contains NUL"));
                }
                let mut v = Zeroizing::new(Vec::with_capacity(p.len() + 1));
                v.extend_from_slice(p);
                v.push(0);
                Some(v)
            }
            (true, None) => return Err(KeyError::Fido(f::FIDO_ERR_PIN_REQUIRED)),
            (false, _) => None,
        };
        // SAFETY: fido_assert_new has no preconditions; null is checked below.
        let mut a = unsafe { f::fido_assert_new() };
        if a.is_null() {
            return Err(KeyError::Fido(f::FIDO_ERR_INTERNAL));
        }
        let out = (|| {
            // SAFETY: (all calls in this block) `a` is a live assertion; every pointer passed
            // (the plan's client data hash, salt, rp, credential) is valid for the length given and outlives the call;
            // libfido2 copies what it keeps.
            unsafe {
                check(f::fido_assert_set_clientdata_hash(
                    a,
                    plan.clientdata_hash.as_ptr(),
                    plan.clientdata_hash.len(),
                ))?;
                if plan.hmac {
                    let salt = salt.ok_or(KeyError::Refused("salt"))?;
                    check(f::fido_assert_set_extensions(a, f::FIDO_EXT_HMAC_SECRET))?;
                    check(f::fido_assert_set_hmac_salt(a, salt.as_ptr(), salt.len()))?;
                }
                check(f::fido_assert_set_rp(a, rp.as_ptr()))?;
                check(f::fido_assert_allow_cred(
                    a,
                    credential.as_ptr(),
                    credential.len(),
                ))?;
                if plan.up != Opt::Omit {
                    check(f::fido_assert_set_up(a, opt(plan.up)))?;
                }
                if plan.uv != Opt::Omit {
                    check(f::fido_assert_set_uv(a, opt(plan.uv)))?;
                }
            }
            let pin_ptr: *const std::ffi::c_char = pin_c
                .as_ref()
                .map_or(std::ptr::null(), |p| p.as_ptr().cast());
            // SAFETY: `self.dev` is open, `a` is configured, `pin_ptr` is null or a NUL-terminated
            // string that outlives the call.
            let r = unsafe { f::fido_dev_get_assert(self.dev, a, pin_ptr) };
            self.finish(r)?;
            if !plan.hmac {
                return Ok(None);
            }
            // SAFETY: the assertion succeeded; index 0 exists (one allowed credential), and the
            // pointer covers `len` bytes owned by `a`.
            let secret = unsafe {
                let len = f::fido_assert_hmac_secret_len(a, 0);
                let p = f::fido_assert_hmac_secret_ptr(a, 0);
                if p.is_null() || len != 32 {
                    return Err(KeyError::Fido(f::FIDO_ERR_INVALID_ARGUMENT));
                }
                let mut s = Zeroizing::new([0u8; 32]);
                s.copy_from_slice(std::slice::from_raw_parts(p, 32));
                s
            };
            Ok(Some(secret))
        })();
        // SAFETY: `a` came from fido_assert_new and is freed exactly once, here (libfido2 clears
        // the hmac-secret buffer it owns on free).
        unsafe { f::fido_assert_free(&raw mut a) };
        out
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        // SAFETY: `self.dev` came from fido_dev_new; close is harmless on a handle that never
        // opened, and free runs exactly once, here.
        unsafe {
            f::fido_dev_close(self.dev);
            f::fido_dev_free(&raw mut self.dev);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opt_maps_to_libfido2_values() {
        assert_eq!(opt(Opt::Omit), f::fido_opt_t_FIDO_OPT_OMIT);
        assert_eq!(opt(Opt::False), f::fido_opt_t_FIDO_OPT_FALSE);
        assert_eq!(opt(Opt::True), f::fido_opt_t_FIDO_OPT_TRUE);
    }

    #[test]
    fn open_does_nothing_once_cancelled() {
        static CANCELLED: AtomicBool = AtomicBool::new(true);
        // A path that doesn't exist: if open went ahead it would fail differently.
        assert!(matches!(
            Device::open("/nonexistent/hidraw99", 10, &CANCELLED),
            Err(KeyError::Cancelled)
        ));
    }

    #[test]
    fn open_refuses_a_path_with_nul_before_touching_libfido2() {
        static NO: AtomicBool = AtomicBool::new(false);
        assert!(matches!(
            Device::open("/dev/hid\0raw0", 10, &NO),
            Err(KeyError::Refused(_))
        ));
    }
}
```

- [ ] **Step 5: `backend.rs`**:

```rust
//! The `Backend` the binaries call: the real one (libfido2) or, in test mode, a fake driven by a
//! JSON file that tests write and read back.

use crate::ffi::Device;
use crate::rules::{DeviceOptions, Opt, Plan, SlotParams, probe_plan, secret_plan};
use crate::{Info, KeyError};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub trait Backend {
    /// # Errors
    /// The device can't be opened or read.
    fn info(&self, path: &str) -> Result<Info, KeyError>;
    /// Whether `credential` lives on this key (no touch, no PIN).
    ///
    /// # Errors
    /// Anything but "present" or "no such credential".
    fn probe(&self, path: &str, credential: &[u8]) -> Result<bool, KeyError>;
    /// The slot's hmac-secret (PIN and touch as the slot requires).
    ///
    /// # Errors
    /// Wrong PIN, timeout, cancel, or any other device error.
    fn secret(
        &self,
        path: &str,
        p: &SlotParams,
        pin: Option<&[u8]>,
    ) -> Result<Zeroizing<[u8; 32]>, KeyError>;
}

pub struct RealBackend {
    pub timeout_ms: i32,
    pub cancel: &'static AtomicBool,
}

impl Backend for RealBackend {
    fn info(&self, path: &str) -> Result<Info, KeyError> {
        Device::open(path, self.timeout_ms, self.cancel)?.info()
    }

    fn probe(&self, path: &str, credential: &[u8]) -> Result<bool, KeyError> {
        let d = Device::open(path, self.timeout_ms, self.cancel)?;
        let plan = probe_plan(DeviceOptions::from_pairs(&d.options()?));
        match d.assert(plan, credential, None, None) {
            Ok(_) => Ok(true),
            Err(KeyError::Fido(e)) if e == libfido2_sys::FIDO_ERR_NO_CREDENTIALS => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn secret(
        &self,
        path: &str,
        p: &SlotParams,
        pin: Option<&[u8]>,
    ) -> Result<Zeroizing<[u8; 32]>, KeyError> {
        let d = Device::open(path, self.timeout_ms, self.cancel)?;
        let plan = secret_plan(DeviceOptions::from_pairs(&d.options()?), p);
        d.assert(plan, &p.credential, Some(&p.salt), pin)?
            .ok_or(KeyError::Fido(libfido2_sys::FIDO_ERR_INVALID_ARGUMENT))
    }
}

/// Test-mode backend. The file holds `{"devices": {path: {...}}, "calls": [...]}`; see the plan's
/// Task 4 for the device fields. Never records PIN or secret bytes.
pub struct FakeBackend {
    file: PathBuf,
    timeout_ms: i32,
    cancel: &'static AtomicBool,
}

const FULL_RETRIES: i64 = 8;

fn opt_name(o: Opt) -> &'static str {
    match o {
        Opt::Omit => "Omit",
        Opt::False => "False",
        Opt::True => "True",
    }
}

fn plan_json(p: Plan) -> Value {
    let hash = p
        .clientdata_hash
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        });
    json!({
        "clientdata_hash": hash,
        "up": opt_name(p.up), "uv": opt_name(p.uv), "send_pin": p.send_pin, "hmac": p.hmac})
}

impl FakeBackend {
    /// # Errors
    /// The file doesn't exist.
    pub fn open(
        file: &Path,
        timeout_ms: i32,
        cancel: &'static AtomicBool,
    ) -> Result<Self, KeyError> {
        if file.is_file() {
            Ok(Self {
                file: file.to_owned(),
                timeout_ms,
                cancel,
            })
        } else {
            Err(KeyError::NotFound)
        }
    }

    fn load(&self) -> Result<Value, KeyError> {
        let text = std::fs::read_to_string(&self.file).map_err(|_| KeyError::NotFound)?;
        serde_json::from_str(&text).map_err(|_| KeyError::Refused("fake file is not JSON"))
    }

    /// Replaces the file atomically (write a sibling, then rename), so a reader that doesn't
    /// take the lock still sees either the old or the new state, never a half-written file.
    fn store(&self, v: &Value) -> Result<(), KeyError> {
        let tmp = self.file.with_extension(format!(
            "tmp.{}.{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&tmp, v.to_string())
            .and_then(|()| std::fs::rename(&tmp, &self.file))
            .map_err(|_| KeyError::Fido(libfido2_sys::FIDO_ERR_INTERNAL))
    }

    /// The recorded calls, for tests.
    ///
    /// # Errors
    /// The fake file can't be read.
    pub fn calls(&self) -> Result<Vec<Value>, KeyError> {
        Ok(self.load()?["calls"]
            .as_array()
            .cloned()
            .unwrap_or_default())
    }

    /// The device object, after modelling a hang (wait for cancel or deadline) and the lock.
    /// Takes the device's lock like libfido2 does (an exclusive `flock`, here on a file next to
    /// the fake, retried until the deadline), so two callers really contend. The returned file
    /// holds the lock until the caller drops it.
    fn lock(&self, path: &str, deadline: Duration) -> Result<std::fs::File, KeyError> {
        let name = path.rsplit('/').next().unwrap_or(path);
        let lock_path = self.file.with_extension(format!("{name}.lock"));
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(lock_path)
            .map_err(|_| KeyError::Fido(libfido2_sys::FIDO_ERR_INTERNAL))?;
        let start = Instant::now();
        loop {
            match f.try_lock() {
                Ok(()) => return Ok(f),
                Err(std::fs::TryLockError::WouldBlock) if start.elapsed() < deadline => {
                    if self.cancel.load(Ordering::SeqCst) || crate::ffi::sigterm_pending() {
                        return Err(KeyError::Cancelled);
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(std::fs::TryLockError::WouldBlock) => return Err(KeyError::Deadline),
                Err(std::fs::TryLockError::Error(_)) => {
                    return Err(KeyError::Fido(libfido2_sys::FIDO_ERR_INTERNAL));
                }
            }
        }
    }

    /// The device, read **after** taking its lock, so a caller that waited never acts on (or
    /// writes back) state from before the previous caller finished.
    fn device(&self, path: &str) -> Result<(Value, std::fs::File), KeyError> {
        let deadline = Duration::from_millis(u64::try_from(self.timeout_ms).unwrap_or(0));
        // As the real Device::open: a cancel already requested means no device work at all.
        if self.cancel.load(Ordering::SeqCst) || crate::ffi::sigterm_pending() {
            return Err(KeyError::Cancelled);
        }
        // Read-only peek: only to model an open that never gets as far as the lock.
        if self.load()?["devices"][path]["stuck_open"].as_bool() == Some(true) {
            // Models fido_dev_open stuck in its flock retries: ignores cancel and the timeout;
            // only the binary's hard deadline ends it.
            loop {
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        let held = self.lock(path, deadline)?;
        let dev = self.load()?["devices"]
            .get(path)
            .cloned()
            .ok_or(KeyError::NotFound)?;
        if let Some(ms) = dev["hold_ms"].as_u64() {
            // A slow operation that keeps the lock, so another caller has to wait for it.
            std::thread::sleep(Duration::from_millis(ms));
        }
        if dev["hang_forever"].as_bool() == Some(true) {
            // Models a touch wait that only ends when interrupted: ignores its own timeout,
            // returns once a cancel arrives (the binary's hard deadline sets one).
            loop {
                if self.cancel.load(Ordering::SeqCst) || crate::ffi::sigterm_pending() {
                    return Err(KeyError::Cancelled);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        if dev["hang"].as_bool() == Some(true) {
            let start = Instant::now();
            while start.elapsed() < deadline {
                if self.cancel.load(Ordering::SeqCst) || crate::ffi::sigterm_pending() {
                    return Err(KeyError::Cancelled);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            return Err(KeyError::Deadline);
        }
        Ok((dev, held))
    }

    fn options(dev: &Value) -> Vec<(String, bool)> {
        dev["options"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|pair| Some((pair[0].as_str()?.to_owned(), pair[1].as_bool()?)))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Load, change and store the whole fake under one file-wide lock, so updates from callers
    /// on different devices (or threads) never overwrite each other.
    fn update<R>(&self, change: impl FnOnce(&mut Value) -> R) -> Result<R, KeyError> {
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.file.with_extension("state.lock"))
            .map_err(|_| KeyError::Fido(libfido2_sys::FIDO_ERR_INTERNAL))?;
        lock.lock()
            .map_err(|_| KeyError::Fido(libfido2_sys::FIDO_ERR_INTERNAL))?;
        let mut all = self.load()?;
        let out = change(&mut all);
        self.store(&all)?;
        Ok(out)
    }

    fn record(&self, op: &str, path: &str, plan: Plan) -> Result<(), KeyError> {
        self.update(|all| {
            if let Some(calls) = all["calls"].as_array_mut() {
                calls.push(json!({"op": op, "path": path, "plan": plan_json(plan)}));
            }
        })
    }
}

impl Backend for FakeBackend {
    fn info(&self, path: &str) -> Result<Info, KeyError> {
        let (dev, _held) = self.device(path)?;
        let aaguid = dev["aaguid"].as_str().unwrap_or_default();
        let bytes: Vec<u8> = (0..aaguid.len() / 2)
            .filter_map(|i| u8::from_str_radix(aaguid.get(2 * i..2 * i + 2)?, 16).ok())
            .collect();
        let retries = |k: &str| dev[k].as_i64().and_then(|n| i32::try_from(n).ok());
        Ok(Info::from_parts(
            path,
            &bytes,
            dev["fw"].as_u64().unwrap_or(0),
            &Self::options(&dev),
            retries("pin_retries"),
            retries("uv_retries"),
        ))
    }

    fn probe(&self, path: &str, credential: &[u8]) -> Result<bool, KeyError> {
        let (dev, _held) = self.device(path)?;
        let plan = probe_plan(DeviceOptions::from_pairs(&Self::options(&dev)));
        self.record("probe", path, plan)?;
        Ok(dev["credentials"]
            .get(STANDARD.encode(credential))
            .is_some())
    }

    fn secret(
        &self,
        path: &str,
        p: &SlotParams,
        pin: Option<&[u8]>,
    ) -> Result<Zeroizing<[u8; 32]>, KeyError> {
        let (dev, _held) = self.device(path)?;
        let plan = secret_plan(DeviceOptions::from_pairs(&Self::options(&dev)), p);
        self.record("secret", path, plan)?;
        let retries = dev["pin_retries"].as_i64().unwrap_or(FULL_RETRIES);
        if plan.send_pin {
            if retries <= 0 {
                return Err(KeyError::Fido(libfido2_sys::FIDO_ERR_PIN_BLOCKED));
            }
            let want = dev["pin"].as_str().unwrap_or_default().as_bytes();
            let got = pin.ok_or(KeyError::Fido(libfido2_sys::FIDO_ERR_PIN_REQUIRED))?;
            let new = if got == want {
                FULL_RETRIES
            } else {
                retries - 1
            };
            self.update(|all| all["devices"][path]["pin_retries"] = json!(new))?;
            if got != want {
                return Err(KeyError::Fido(libfido2_sys::FIDO_ERR_PIN_INVALID));
            }
        }
        let b64 = dev["credentials"]
            .get(STANDARD.encode(&p.credential))
            .and_then(Value::as_str)
            .ok_or(KeyError::Fido(libfido2_sys::FIDO_ERR_NO_CREDENTIALS))?;
        let bytes = Zeroizing::new(
            STANDARD
                .decode(b64)
                .map_err(|_| KeyError::Refused("fake secret"))?,
        );
        let mut out = Zeroizing::new([0u8; 32]);
        if bytes.len() != 32 {
            return Err(KeyError::Fido(libfido2_sys::FIDO_ERR_INVALID_ARGUMENT));
        }
        out.copy_from_slice(&bytes);
        Ok(out)
    }
}

pub const TEST_VAR: &str = "OMARCHY_AUTH_PROMPTS_TEST";
pub const FAKE_VAR: &str = "OMARCHY_AUTH_PROMPTS_FIDO2_FAKE";

/// The fake when the test flag is set and a fake file is named; nothing (an error) when the test
/// flag is set without one, so a test can never reach a real key; the real backend otherwise.
///
/// # Errors
/// Test mode without a usable fake file.
pub fn backend_from_env(
    timeout_ms: i32,
    cancel: &'static AtomicBool,
) -> Result<Box<dyn Backend>, KeyError> {
    let test_mode = std::env::var(TEST_VAR).as_deref() == Ok("1");
    backend_for(
        test_mode,
        std::env::var_os(FAKE_VAR).as_deref().map(Path::new),
        timeout_ms,
        cancel,
    )
}

/// `backend_from_env` without the environment, so the rule is unit-testable.
///
/// # Errors
/// Test mode without a usable fake file.
pub fn backend_for(
    test_mode: bool,
    fake: Option<&Path>,
    timeout_ms: i32,
    cancel: &'static AtomicBool,
) -> Result<Box<dyn Backend>, KeyError> {
    if test_mode {
        let file = fake.ok_or(KeyError::NotFound)?;
        return Ok(Box::new(FakeBackend::open(file, timeout_ms, cancel)?));
    }
    Ok(Box::new(RealBackend { timeout_ms, cancel }))
}
```

- [ ] **Step 6: Run** — `cargo test -p keys` → PASS; `make gate`; writing-rust `resolve_gate.sh --run boot/crates/keys` → exit 0. Dispatch the writing-rust `rust-reviewer` agent on `ffi.rs` and fix what it reports.

- [ ] **Step 7: Commit**

```bash
git add boot/crates/keys/src
git commit -m "M4 keys: Info, libfido2 safe wrapper, test-mode fake backend"
```

---

#### Task 5: The `auth-prompts-fido2` binary

**Files:**

- Create: `boot/bins/auth-prompts-fido2/src/cli.rs` (the pure parts, with unit tests)
- Modify: `boot/bins/auth-prompts-fido2/src/main.rs` (process plumbing only; full content below)
- Create: `boot/bins/auth-prompts-fido2/tests/cli.rs` (the CLI contract)

**Interfaces:**

- Consumes: `keys::{KeyError, backend_from_env, backend::{TEST_VAR, FAKE_VAR}, rules::{parse_probe, parse_slot}, sysfs::{fido_nodes, SYSFS_HIDRAW, DEV_DIR}}`.
- Produces — the CLI contract parts 2–4 call:
  - `--version` → `{"version":"0.1.0"}`
  - `list [--timeout-ms N]` → one entry per sysfs FIDO node (test mode: the fake's devices), one device open at a time: an `Info`, or `{"path", "error", "code"}` for a node whose read failed (never omitted)
  - `info --device P`; `retries --device P` → `{"pin_retries": N|null}`
  - `probe --device P` (stdin `{rp, credential}`) → `{"present": bool}`
  - `secret --device P --pin-fd N` (stdin slot JSON; PIN from fd N ≥ 3, max 256 bytes, one trailing `\n` stripped) → `{"passphrase": "<44-char base64>"}`
  - exit codes and stderr JSON as in Global Constraints

- [ ] **Step 1: Unit tests for the pure parts** — bottom of `src/cli.rs` (argument rules incl. repeated flags and timeout range, PIN trimming, deadline rounding, `list` entries never dropping a key, the passphrase line):

```rust
#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Result<Args, KeyError> {
        parse_args(v.iter().map(|s| (*s).to_owned()))
    }

    #[test]
    fn parses_all_flags() {
        let a = args(&[
            "secret",
            "--device",
            "/dev/hidraw3",
            "--pin-fd",
            "3",
            "--timeout-ms",
            "900",
        ])
        .expect("valid");
        assert_eq!(
            a,
            Args {
                command: "secret".into(),
                device: Some("/dev/hidraw3".into()),
                pin_fd: Some(3),
                timeout_ms: Some(900)
            }
        );
    }

    #[test]
    fn refuses_bad_arguments() {
        for bad in [
            &[][..],
            &["list", "--device"],
            &["list", "--bogus", "x"],
            &["list", "--pin-fd", "three"],
            &["list", "--timeout-ms", "0"],
            &["list", "--timeout-ms", "-5"],
            &["list", "--timeout-ms", "600001"],
            &["info", "--device", "/dev/a", "--device", "/dev/b"],
        ] {
            let got = args(bad);
            assert!(
                matches!(got, Err(KeyError::Refused(_))),
                "{bad:?} gave {got:?}"
            );
        }
    }

    #[test]
    fn trim_pin_strips_exactly_one_newline() {
        for (input, want) in [
            (&b"1234\n"[..], &b"1234"[..]),
            (b"1234\n\n", b"1234\n"),
            (b"1234\r\n", b"1234\r"),
            (b"1234", b"1234"),
            (b"", b""),
            ("pä55\n".as_bytes(), "pä55".as_bytes()),
        ] {
            let mut v = input.to_vec();
            trim_pin(&mut v).expect("short");
            assert_eq!(v, want, "{input:?}");
        }
        let mut long = vec![b'1'; PIN_MAX + 1];
        assert!(trim_pin(&mut long).is_err());
        let mut max = vec![b'1'; PIN_MAX];
        assert!(trim_pin(&mut max).is_ok());
    }

    #[test]
    fn deadline_rounds_up_and_adds_grace() {
        assert_eq!(deadline_secs(1), 1 + HARD_GRACE_S);
        assert_eq!(deadline_secs(1000), 1 + HARD_GRACE_S);
        assert_eq!(deadline_secs(1001), 2 + HARD_GRACE_S);
        assert_eq!(deadline_secs(30_000), 30 + HARD_GRACE_S);
        assert_eq!(deadline_secs(-1), HARD_GRACE_S);
    }

    #[test]
    fn list_entry_never_drops_a_key() {
        let ok = Info::from_parts("/dev/hidraw3", &[0xab], 1, &[], Some(8), None);
        assert_eq!(list_entry("/dev/hidraw3", Ok(ok))["pin_retries"], 8);
        let bad = list_entry("/dev/hidraw4", Err(KeyError::Deadline));
        assert_eq!(bad["path"], "/dev/hidraw4");
        assert_eq!(bad["code"], 6);
    }

    #[test]
    fn write_passphrase_shape_and_refusal() {
        let mut out = Vec::new();
        write_passphrase(&mut out, "AAECAw==").expect("write");
        assert_eq!(out, b"{\"passphrase\":\"AAECAw==\"}\n");
        let parsed: Value = serde_json::from_slice(&out).expect("valid JSON");
        assert_eq!(parsed["passphrase"], "AAECAw==");
        assert!(write_passphrase(&mut Vec::new(), "a\"b").is_err());
        assert!(write_passphrase(&mut Vec::new(), "a\\nb").is_err());
    }
}
```

- [ ] **Step 2: Run** — `cargo test -p auth-prompts-fido2 --bin auth-prompts-fido2` → compile failure.

- [ ] **Step 3: Implement `src/cli.rs`** (above its tests):

```rust
//! The binary's pure parts: argument parsing, PIN trimming, deadlines, output shapes. No I/O
//! beyond the writer a caller passes, so every rule here has a unit test.

use keys::{Info, KeyError};
use serde_json::{Value, json};
use std::io::Write;

/// Seconds past the libfido2 timeout before the hard deadline fires. Covers what that timeout
/// doesn't: `fido_dev_open`'s flock retries while another program holds the key.
pub const HARD_GRACE_S: u32 = 2;
pub const PIN_MAX: usize = 256;

#[derive(Debug, PartialEq, Eq)]
pub struct Args {
    pub command: String,
    pub device: Option<String>,
    pub pin_fd: Option<i32>,
    pub timeout_ms: Option<i32>,
}

/// # Errors
/// No subcommand, an unknown flag, a flag without a value, a repeated flag, or a bad number.
pub fn parse_args(mut it: impl Iterator<Item = String>) -> Result<Args, KeyError> {
    let command = it.next().ok_or(KeyError::Refused("no subcommand"))?;
    let mut a = Args {
        command,
        device: None,
        pin_fd: None,
        timeout_ms: None,
    };
    while let Some(flag) = it.next() {
        let value = it.next().ok_or(KeyError::Refused("flag without a value"))?;
        let slot_taken = match flag.as_str() {
            "--device" => a.device.replace(value).is_some(),
            "--pin-fd" => {
                let fd = value.parse().map_err(|_| KeyError::Refused("--pin-fd"))?;
                a.pin_fd.replace(fd).is_some()
            }
            "--timeout-ms" => {
                let ms: i32 = value
                    .parse()
                    .map_err(|_| KeyError::Refused("--timeout-ms"))?;
                if !(1..=600_000).contains(&ms) {
                    return Err(KeyError::Refused("--timeout-ms out of range (1..600000)"));
                }
                a.timeout_ms.replace(ms).is_some()
            }
            _ => return Err(KeyError::Refused("unknown flag")),
        };
        if slot_taken {
            return Err(KeyError::Refused("flag given twice"));
        }
    }
    Ok(a)
}

/// Removes exactly one trailing `\n`; every other byte (including `\r` and non-ASCII) stays.
///
/// # Errors
/// More than `PIN_MAX` bytes.
pub fn trim_pin(pin: &mut Vec<u8>) -> Result<(), KeyError> {
    if pin.len() > PIN_MAX {
        return Err(KeyError::Refused("PIN too long"));
    }
    if pin.last() == Some(&b'\n') {
        pin.pop();
    }
    Ok(())
}

/// The hard deadline in whole seconds for one operation of `timeout_ms`.
pub fn deadline_secs(timeout_ms: i32) -> u32 {
    u32::try_from(timeout_ms.max(0)).unwrap_or(0).div_ceil(1000) + HARD_GRACE_S
}

/// One `list` entry: the key's `Info`, or its path with the error, never nothing.
pub fn list_entry(path: &str, result: Result<Info, KeyError>) -> Value {
    match result {
        Ok(i) => serde_json::to_value(i)
            .unwrap_or_else(|_| json!({"path": path, "error": "serialise", "code": 1})),
        Err(e) => json!({"path": path, "error": e.text(), "code": e.exit_code()}),
    }
}

/// Writes `{"passphrase":"<p>"}\n` straight to `w`, with no owned copy of `p`. `p` must be
/// standard base64 (no characters JSON would escape); anything else is refused.
///
/// # Errors
/// `p` isn't base64, or the writer fails.
pub fn write_passphrase(w: &mut impl Write, p: &str) -> std::io::Result<()> {
    if !p
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
    {
        return Err(std::io::Error::other("passphrase is not base64"));
    }
    w.write_all(b"{\"passphrase\":\"")?;
    w.write_all(p.as_bytes())?;
    w.write_all(b"\"}\n")
}
```

- [ ] **Step 4: Run** → the 6 unit tests PASS.

- [ ] **Step 5: Failing integration tests** — `tests/cli.rs` (17 tests; covers the hard deadline during a wait going through the cancel path, and Review Focus 1, 3 and 5, with **two real processes on one shared fake lock** for contention (the second times out with 6, a later call succeeds), a key that fails during `list` (still listed), SIGTERM during `list` (exit 6, nothing printed), SIGTERM while stdin is held open (exit 6), a stuck open ended by the hard deadline, and a closed `--pin-fd`, refused with exit 2, not an abort):

```rust
//! The CLI contract, against the test-mode fake. No test opens a real device.

use std::io::Write as _;
use std::os::fd::FromRawFd as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_auth-prompts-fido2");
const SECRET: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const SLOT: &str = r#"{"rp":"io.systemd.cryptsetup","credential":"AQID","salt":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","client_pin_required":true,"up_required":true,"uv_required":null}"#;

fn fake(tag: &str, pin: &str, hang: bool, hold_ms: u64) -> PathBuf {
    let d = std::env::temp_dir().join(format!("fido2-cli-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("mkdir");
    let f = d.join("fake.json");
    let body = serde_json::json!({
        "devices": {"/dev/hidraw9": {
            "aaguid": "ff4dac45ede84ec2aced2c9ebf1bc0f3", "fw": 328_707,
            "options": [["rk", true], ["up", true], ["clientPin", true]],
            "pin_retries": 8, "uv_retries": null, "pin": pin,
            "credentials": {"AQID": SECRET}, "hang": hang, "hold_ms": hold_ms}},
        "calls": []
    });
    std::fs::write(&f, body.to_string()).expect("write fake");
    f
}

fn command(fake: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.args(args)
        .env("OMARCHY_AUTH_PROMPTS_TEST", "1")
        .env("OMARCHY_AUTH_PROMPTS_FIDO2_FAKE", fake)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

/// Puts `pin` on the child's fd 3 through a pipe.
fn with_pin(cmd: &mut Command, pin: &[u8]) {
    let mut fds = [0; 2];
    // SAFETY: `fds` is a valid two-int array for pipe2 to fill.
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: fds[1] is the pipe's write end we just created and own.
    let mut w = unsafe { std::fs::File::from_raw_fd(fds[1]) };
    w.write_all(pin).expect("write pin");
    drop(w);
    let read_end = fds[0];
    // SAFETY: pre_exec runs in the forked child before exec; dup2 and fcntl are
    // async-signal-safe. dup2 onto fd 3 clears CLOEXEC on the copy; when the read end already *is*
    // fd 3, dup2 is a no-op, so CLOEXEC is cleared with fcntl instead.
    unsafe {
        cmd.pre_exec(move || {
            let r = if read_end == 3 {
                libc::fcntl(3, libc::F_SETFD, 0)
            } else {
                libc::dup2(read_end, 3)
            };
            if r == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

fn run(mut cmd: Command, stdin: &str) -> Output {
    let mut child = cmd.spawn().expect("spawn");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(stdin.as_bytes())
        .expect("write stdin");
    child.wait_with_output().expect("wait")
}

fn secret_with_pin(fake: &Path, pin: &[u8]) -> Output {
    let mut cmd = command(
        fake,
        &["secret", "--device", "/dev/hidraw9", "--pin-fd", "3"],
    );
    with_pin(&mut cmd, pin);
    run(cmd, SLOT)
}

fn json(bytes: &[u8]) -> serde_json::Value {
    serde_json::from_slice(bytes).expect("JSON")
}

fn pin_retries(fake: &Path) -> serde_json::Value {
    json(&run(command(fake, &["info", "--device", "/dev/hidraw9"]), "").stdout)["pin_retries"]
        .clone()
}

#[test]
fn test_secret_ok_prints_44_char_passphrase() {
    let f = fake("ok", "1234", false, 0);
    let o = secret_with_pin(&f, b"1234");
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(json(&o.stdout)["passphrase"], SECRET);
    assert_eq!(o.stderr, b"");
}

#[test]
fn test_wrong_pin_exit_3_and_counter_drops() {
    let f = fake("wrong", "1234", false, 0);
    assert_eq!(secret_with_pin(&f, b"0000").status.code(), Some(3));
    assert_eq!(pin_retries(&f), 7);
}

#[test]
fn test_pin_fd_strips_one_newline_only() {
    let f = fake("nl", "1234", false, 0);
    assert_eq!(secret_with_pin(&f, b"1234\n").status.code(), Some(0));
    assert_eq!(secret_with_pin(&f, b"1234\n\n").status.code(), Some(3));
    let u = fake("utf8", "pä55", false, 0);
    assert_eq!(
        secret_with_pin(&u, "pä55".as_bytes()).status.code(),
        Some(0)
    );
}

#[test]
fn test_refused_input_exit_2_and_key_untouched() {
    let f = fake("refuse", "1234", false, 0);
    let mut cmd = command(&f, &["secret", "--device", "/dev/hidraw9", "--pin-fd", "3"]);
    with_pin(&mut cmd, b"1234");
    let o = run(cmd, &SLOT.replace("io.systemd.cryptsetup", "evil.example"));
    assert_eq!(o.status.code(), Some(2));
    let calls = json(std::fs::read(&f).expect("fake").as_slice())["calls"].clone();
    assert_eq!(calls, serde_json::json!([]));
}

#[test]
fn test_deadline_on_hanging_device() {
    let f = fake("hang", "1234", true, 0);
    let start = Instant::now();
    let mut cmd = command(
        &f,
        &["info", "--device", "/dev/hidraw9", "--timeout-ms", "300"],
    );
    cmd.stdin(Stdio::null());
    let o = cmd.output().expect("run");
    assert_eq!(o.status.code(), Some(6));
    // Generous margins: omarchy-main often runs at load 6-11.
    assert!(start.elapsed() < Duration::from_secs(4));
    assert_eq!(json(&o.stderr)["code"], 6);
}

#[test]
fn test_sigterm_cancels_and_exits_6() {
    let f = fake("term", "1234", true, 0);
    let mut cmd = command(
        &f,
        &["info", "--device", "/dev/hidraw9", "--timeout-ms", "20000"],
    );
    cmd.stdin(Stdio::null());
    let child = cmd.spawn().expect("spawn");
    std::thread::sleep(Duration::from_millis(200));
    let start = Instant::now();
    // SAFETY: plain kill(2) on our own child's pid.
    unsafe { libc::kill(i32::try_from(child.id()).expect("pid"), libc::SIGTERM) };
    let o = child.wait_with_output().expect("wait");
    assert_eq!(o.status.code(), Some(6));
    assert!(start.elapsed() < Duration::from_secs(3));
}

#[test]
fn test_second_caller_times_out_cleanly() {
    // Two real processes on one shared fake lock: the first holds it 1.5 s, the second gives up
    // after its 300 ms timeout with exit 6, and a third call after the first finishes works.
    let f = fake("lock", "1234", false, 1500);
    let mut first = command(
        &f,
        &["info", "--device", "/dev/hidraw9", "--timeout-ms", "5000"],
    );
    first.stdin(Stdio::null());
    let holder = first.spawn().expect("spawn holder");
    std::thread::sleep(Duration::from_millis(300));
    let mut second = command(
        &f,
        &["info", "--device", "/dev/hidraw9", "--timeout-ms", "300"],
    );
    second.stdin(Stdio::null());
    let start = Instant::now();
    assert_eq!(second.output().expect("run").status.code(), Some(6));
    assert!(start.elapsed() < Duration::from_secs(4));
    assert_eq!(
        holder.wait_with_output().expect("wait").status.code(),
        Some(0)
    );
    let mut v = json(&std::fs::read(&f).expect("fake"));
    v["devices"]["/dev/hidraw9"]["hold_ms"] = serde_json::json!(0);
    std::fs::write(&f, v.to_string()).expect("write");
    assert_eq!(pin_retries(&f), 8, "the lock is free again");
}

#[test]
fn test_probe_present_and_absent() {
    let f = fake("probe", "1234", false, 0);
    let present = run(
        command(&f, &["probe", "--device", "/dev/hidraw9"]),
        r#"{"rp":"io.systemd.cryptsetup","credential":"AQID"}"#,
    );
    assert_eq!(
        (
            present.status.code(),
            json(&present.stdout)["present"].clone()
        ),
        (Some(0), serde_json::json!(true))
    );
    let absent = run(
        command(&f, &["probe", "--device", "/dev/hidraw9"]),
        r#"{"rp":"io.systemd.cryptsetup","credential":"AAAA"}"#,
    );
    assert_eq!(json(&absent.stdout)["present"], false);
}

#[test]
fn test_list_and_info_shapes() {
    let f = fake("list", "1234", false, 0);
    let o = run(command(&f, &["list"]), "");
    let v = json(&o.stdout);
    assert_eq!(v.as_array().map(Vec::len), Some(1));
    assert_eq!(v[0]["pin_retries"], 8);
    assert_eq!(v[0]["uv_retries"], serde_json::Value::Null);
    assert_eq!(v[0]["client_pin"], true);
    assert_eq!(v[0]["bio"], false);
    assert_eq!(v[0]["aaguid"], "ff4dac45ede84ec2aced2c9ebf1bc0f3");
}

#[test]
fn test_test_flag_without_fake_touches_nothing() {
    let o = Command::new(BIN)
        .arg("list")
        .env("OMARCHY_AUTH_PROMPTS_TEST", "1")
        .env_remove("OMARCHY_AUTH_PROMPTS_FIDO2_FAKE")
        .stdin(Stdio::null())
        .output()
        .expect("run");
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(o.stdout, b"");
}

#[test]
fn test_list_keeps_a_failing_key() {
    let d = std::env::temp_dir().join(format!("fido2-cli-two-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("mkdir");
    let f = d.join("fake.json");
    let healthy = serde_json::json!({"aaguid": "ff4dac45ede84ec2aced2c9ebf1bc0f3", "fw": 1,
        "options": [["up", true], ["clientPin", true]], "pin_retries": 8, "uv_retries": null,
        "pin": "1234", "credentials": {}, "hang": false});
    let mut failing = healthy.clone();
    failing["hang"] = serde_json::json!(true);
    let body = serde_json::json!({"devices": {"/dev/hidraw9": healthy, "/dev/hidraw10": failing}, "calls": []});
    std::fs::write(&f, body.to_string()).expect("write fake");
    let o = run(command(&f, &["list", "--timeout-ms", "300"]), "");
    let v = json(&o.stdout);
    let entries = v.as_array().expect("array");
    assert_eq!(
        entries.len(),
        2,
        "a failing key must not vanish from the list"
    );
    let bad = entries
        .iter()
        .find(|e| e["path"] == "/dev/hidraw10")
        .expect("listed");
    assert_eq!(bad["code"], 6);
}

#[test]
fn test_hard_deadline_ends_a_stuck_open() {
    let f = fake("stuck", "1234", false, 0);
    let mut v = json(&std::fs::read(&f).expect("fake"));
    v["devices"]["/dev/hidraw9"]["stuck_open"] = serde_json::json!(true);
    std::fs::write(&f, v.to_string()).expect("write");
    let start = Instant::now();
    let mut cmd = command(
        &f,
        &["info", "--device", "/dev/hidraw9", "--timeout-ms", "300"],
    );
    cmd.stdin(Stdio::null());
    let o = cmd.output().expect("run");
    assert_eq!(o.status.code(), Some(6));
    assert!(
        start.elapsed() < Duration::from_secs(8),
        "hard deadline is timeout + 2 s, plus load margin"
    );
    assert_eq!(json(&o.stderr)["code"], 6);
}

#[test]
fn test_sigterm_while_waiting_for_stdin_exits_6() {
    let f = fake("stdin", "1234", false, 0);
    let mut cmd = command(&f, &["probe", "--device", "/dev/hidraw9"]);
    let mut child = cmd.spawn().expect("spawn");
    let _held_open = child.stdin.take(); // never written, never closed until the end
    std::thread::sleep(Duration::from_millis(200));
    // SAFETY: plain kill(2) on our own child's pid.
    unsafe { libc::kill(i32::try_from(child.id()).expect("pid"), libc::SIGTERM) };
    let start = Instant::now();
    let o = child.wait_with_output().expect("wait");
    assert_eq!(o.status.code(), Some(6));
    assert!(start.elapsed() < Duration::from_secs(3));
}

#[test]
fn test_sigterm_during_list_exits_6_not_an_entry() {
    let f = fake("listterm", "1234", true, 0);
    let mut cmd = command(&f, &["list", "--timeout-ms", "20000"]);
    cmd.stdin(Stdio::null());
    let child = cmd.spawn().expect("spawn");
    std::thread::sleep(Duration::from_millis(200));
    // SAFETY: plain kill(2) on our own child's pid.
    unsafe { libc::kill(i32::try_from(child.id()).expect("pid"), libc::SIGTERM) };
    let o = child.wait_with_output().expect("wait");
    assert_eq!(o.status.code(), Some(6));
    assert_eq!(o.stdout, b"", "no list printed");
}

#[test]
fn test_hard_deadline_during_a_wait_cancels_the_key_first() {
    // The wait ignores its own timeout; the hard deadline (timeout + 2 s) must go through the
    // cancel path (normal "cancelled" error, after CTAPHID_CANCEL), not the immediate exit.
    let f = fake("forever", "1234", false, 0);
    let mut v = json(&std::fs::read(&f).expect("fake"));
    v["devices"]["/dev/hidraw9"]["hang_forever"] = serde_json::json!(true);
    std::fs::write(&f, v.to_string()).expect("write");
    let start = Instant::now();
    let mut cmd = command(
        &f,
        &["info", "--device", "/dev/hidraw9", "--timeout-ms", "300"],
    );
    cmd.stdin(Stdio::null());
    let o = cmd.output().expect("run");
    assert_eq!(o.status.code(), Some(6));
    assert_eq!(json(&o.stderr)["error"], "cancelled");
    assert!(start.elapsed() < Duration::from_secs(8));
}

#[test]
fn test_closed_pin_fd_is_refused_not_aborted() {
    let f = fake("closedfd", "1234", false, 0);
    let o = run(
        command(&f, &["secret", "--device", "/dev/hidraw9", "--pin-fd", "9"]),
        SLOT,
    );
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn test_secret_never_on_stderr() {
    let f = fake("stderr", "1234", false, 0);
    for pin in [&b"0000"[..], b"1234"] {
        let o = secret_with_pin(&f, pin);
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(!err.contains("1234") && !err.contains(SECRET), "{err}");
    }
}
```

- [ ] **Step 6: Run** — `cd boot && OMARCHY_AUTH_PROMPTS_TEST=1 cargo test -p auth-prompts-fido2 --test cli` → fail (stub main).

- [ ] **Step 7: Implement `main.rs`**:

```rust
//! auth-prompts-fido2: one key, one operation, JSON in and out.
//!
//! `list`, `info --device P`, `retries --device P`, `probe --device P` (stdin `{rp, credential}`),
//! `secret --device P --pin-fd N` (stdin slot JSON). Exit codes: see `keys::rules`.
//! The pure parts live in `cli`; this file holds the process plumbing (signals, fds, stdin).

mod cli;

use base64::Engine as _;
use cli::{Args, deadline_secs, list_entry, parse_args, trim_pin, write_passphrase};
use keys::rules::{parse_probe, parse_slot};
use keys::sysfs::{DEV_DIR, SYSFS_HIDRAW, fido_nodes};
use keys::{KeyError, backend_from_env};
use serde_json::{Value, json};
use std::io::Read as _;
use std::os::fd::FromRawFd as _;
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroizing;

static CANCEL: AtomicBool = AtomicBool::new(false);
/// Set once device work starts. Before that, SIGTERM ends the process at once (nothing is
/// outstanding on a key); after it, SIGTERM is blocked and only interrupts device waits.
static DEVICE_PHASE: AtomicBool = AtomicBool::new(false);
const STDIN_MAX: u64 = 16 * 1024;
/// How long stdin and the PIN pipe may take to arrive (a writer that never closes its end).
const INPUT_DEADLINE_MS: i32 = 30_000;
const DEADLINE_MSG: &[u8] = b"{\"code\":6,\"error\":\"timed out (hard deadline)\"}\n";
const CANCEL_MSG: &[u8] = b"{\"code\":6,\"error\":\"cancelled\"}\n";

extern "C" fn on_sigterm(_: libc::c_int) {
    if DEVICE_PHASE.load(Ordering::SeqCst) {
        // Only an atomic store: async-signal-safe. ffi::Device::finish sees it and cancels.
        CANCEL.store(true, Ordering::SeqCst);
    } else {
        // SAFETY: write(2) and _exit(2) are async-signal-safe; the message is a static string.
        unsafe {
            libc::write(2, CANCEL_MSG.as_ptr().cast(), CANCEL_MSG.len());
            libc::_exit(6);
        }
    }
}

/// Set when the hard deadline has fired once.
static DEADLINE_FIRED: AtomicBool = AtomicBool::new(false);
/// After the first expiry, how long the normal path gets to cancel the key and exit 6 itself.
const DEADLINE_BACKSTOP_S: u32 = 1;

/// Hard deadline. Before device work: exit at once. During device work: first set `CANCEL` (an
/// interrupted touch wait then returns, `Device::finish` sends `CTAPHID_CANCEL` and the helper
/// exits 6 normally), and re-arm a 1 s backstop; if that fires too (e.g. stuck in
/// `fido_dev_open`'s flock retries, where nothing checks the flag), exit at once.
extern "C" fn on_sigalrm(_: libc::c_int) {
    if DEVICE_PHASE.load(Ordering::SeqCst) && !DEADLINE_FIRED.swap(true, Ordering::SeqCst) {
        CANCEL.store(true, Ordering::SeqCst);
        // SAFETY: alarm(2) is async-signal-safe.
        unsafe { libc::alarm(DEADLINE_BACKSTOP_S) };
        return;
    }
    // SAFETY: write(2) and _exit(2) are async-signal-safe; the message is a static byte string.
    unsafe {
        libc::write(2, DEADLINE_MSG.as_ptr().cast(), DEADLINE_MSG.len());
        libc::_exit(6);
    }
}

/// Installs the SIGTERM and SIGALRM handlers. SIGTERM stays deliverable until `device_phase`.
fn setup_signals() {
    // SAFETY: sigaction is plain data, fully initialised by sigemptyset and the field writes
    // below before use; both handlers are async-signal-safe.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_sigterm as *const () as usize;
        libc::sigemptyset(&raw mut sa.sa_mask);
        libc::sigaction(libc::SIGTERM, &raw const sa, std::ptr::null_mut());
        let mut alrm: libc::sigaction = std::mem::zeroed();
        alrm.sa_sigaction = on_sigalrm as *const () as usize;
        libc::sigemptyset(&raw mut alrm.sa_mask);
        libc::sigaction(libc::SIGALRM, &raw const alrm, std::ptr::null_mut());
    }
}

/// From here on SIGTERM is blocked except during device waits (`keys::ffi` unblocks it there),
/// and only sets `CANCEL`. Called right before the first device call.
///
/// Order matters: SIGTERM is blocked **first**, then the flag is set. A SIGTERM before the block
/// still exits at once (flag unset); one after it stays pending, and `Device::open` and every
/// later step see it (`sigterm_pending`) and do no device work.
fn device_phase() {
    // SAFETY: sigset_t is plain data, fully initialised by sigemptyset before use.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut set);
        libc::sigaddset(&raw mut set, libc::SIGTERM);
        libc::pthread_sigmask(libc::SIG_BLOCK, &raw const set, std::ptr::null_mut());
    }
    DEVICE_PHASE.store(true, Ordering::SeqCst);
}

/// (Re)arms the hard deadline for one device operation of `timeout_ms`.
fn arm_deadline(timeout_ms: i32) {
    // SAFETY: alarm(2) only (re)sets this process's SIGALRM timer.
    unsafe { libc::alarm(deadline_secs(timeout_ms)) };
}

fn read_stdin() -> Result<String, KeyError> {
    arm_deadline(INPUT_DEADLINE_MS);
    let mut s = String::new();
    std::io::stdin()
        .take(STDIN_MAX + 1)
        .read_to_string(&mut s)
        .map_err(|_| KeyError::Refused("stdin is not UTF-8"))?;
    if s.len() as u64 > STDIN_MAX {
        return Err(KeyError::Refused("stdin too large"));
    }
    Ok(s)
}

/// The PIN from fd `fd` (see `cli::trim_pin`).
fn read_pin(fd: i32) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    if fd < 3 {
        return Err(KeyError::Refused("--pin-fd must be 3 or higher"));
    }
    // SAFETY: fcntl(F_GETFD) only queries the descriptor table; it is valid for any int.
    if unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1 {
        return Err(KeyError::Refused("--pin-fd is not an open descriptor"));
    }
    // SAFETY: `fd` is open (checked above) and was handed to us for this use (`--pin-fd`); we take
    // ownership and it is closed once, when `f` drops. fds 0-2 are refused above.
    let f = unsafe { std::fs::File::from_raw_fd(fd) };
    arm_deadline(INPUT_DEADLINE_MS);
    // Capacity reserved up front so reading never reallocates and leaves an unwiped copy.
    let mut pin = Zeroizing::new(Vec::with_capacity(cli::PIN_MAX + 1));
    f.take(cli::PIN_MAX as u64 + 1)
        .read_to_end(&mut pin)
        .map_err(|_| KeyError::Refused("PIN fd unreadable"))?;
    trim_pin(&mut pin)?;
    Ok(pin)
}

fn device(a: &Args) -> Result<&str, KeyError> {
    a.device
        .as_deref()
        .ok_or(KeyError::Refused("--device missing"))
}

/// What a command prints: JSON, or the passphrase, which is written without an owned copy.
enum Output {
    Json(Value),
    Passphrase(Zeroizing<String>),
}

fn run(a: &Args) -> Result<Output, KeyError> {
    let short = a.timeout_ms.unwrap_or(5000);
    match a.command.as_str() {
        "--version" => Ok(Output::Json(json!({"version": env!("CARGO_PKG_VERSION")}))),
        "list" => {
            let b = backend_from_env(short, &CANCEL)?;
            let paths: Vec<String> = if std::env::var(keys::backend::TEST_VAR).as_deref() == Ok("1")
            {
                fake_paths()?
            } else {
                fido_nodes(Path::new(SYSFS_HIDRAW), Path::new(DEV_DIR))
                    .into_iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect()
            };
            // One device at a time, and every node is listed (see `cli::list_entry`). A cancel
            // stops the walk and is the command's result (exit 6), never an entry.
            device_phase();
            let mut entries = Vec::with_capacity(paths.len());
            for p in &paths {
                arm_deadline(short);
                let r = b.info(p);
                if matches!(r, Err(KeyError::Cancelled)) || CANCEL.load(Ordering::SeqCst) {
                    return Err(KeyError::Cancelled);
                }
                entries.push(list_entry(p, r));
            }
            Ok(Output::Json(Value::Array(entries)))
        }
        "info" => {
            device_phase();
            arm_deadline(short);
            let i = backend_from_env(short, &CANCEL)?.info(device(a)?)?;
            serde_json::to_value(i)
                .map(Output::Json)
                .map_err(|_| KeyError::Refused("serialise"))
        }
        "retries" => {
            device_phase();
            arm_deadline(short);
            let i = backend_from_env(short, &CANCEL)?.info(device(a)?)?;
            Ok(Output::Json(json!({"pin_retries": i.pin_retries})))
        }
        "probe" => {
            let cred = parse_probe(&read_stdin()?).map_err(|r| KeyError::Refused(r.0))?;
            device_phase();
            arm_deadline(short);
            let present = backend_from_env(short, &CANCEL)?.probe(device(a)?, &cred)?;
            Ok(Output::Json(json!({"present": present})))
        }
        "secret" => {
            let slot = parse_slot(&read_stdin()?).map_err(|r| KeyError::Refused(r.0))?;
            let pin = match a.pin_fd {
                Some(fd) => Some(read_pin(fd)?),
                None if slot.client_pin_required => {
                    return Err(KeyError::Refused("slot needs a PIN: --pin-fd"));
                }
                None => None,
            };
            let long = a.timeout_ms.unwrap_or(30_000);
            device_phase();
            arm_deadline(long);
            let b = backend_from_env(long, &CANCEL)?;
            let secret = b.secret(device(a)?, &slot, pin.as_deref().map(Vec::as_slice))?;
            // Exactly 44 bytes reserved, so encoding never reallocates and leaves a stray copy.
            let mut passphrase = Zeroizing::new(String::with_capacity(44));
            base64::engine::general_purpose::STANDARD
                .encode_string(secret.as_slice(), &mut passphrase);
            Ok(Output::Passphrase(passphrase))
        }
        _ => Err(KeyError::Refused("unknown subcommand")),
    }
}

/// In test mode `list` walks the fake's devices instead of sysfs.
fn fake_paths() -> Result<Vec<String>, KeyError> {
    let file = std::env::var_os(keys::backend::FAKE_VAR).ok_or(KeyError::NotFound)?;
    let text = std::fs::read_to_string(file).map_err(|_| KeyError::NotFound)?;
    let v: Value = serde_json::from_str(&text).map_err(|_| KeyError::NotFound)?;
    Ok(v["devices"]
        .as_object()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default())
}

fn main() -> ExitCode {
    setup_signals();
    let result = parse_args(std::env::args().skip(1)).and_then(|a| run(&a));
    match result {
        Ok(Output::Json(v)) => {
            println!("{v}");
            ExitCode::SUCCESS
        }
        Ok(Output::Passphrase(p)) => {
            // SAFETY: fd 1 is our stdout for the whole process; ManuallyDrop keeps it open.
            let mut out = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(1) });
            match write_passphrase(&mut *out, &p) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::from(1),
            }
        }
        Err(e) => {
            eprintln!("{}", json!({"error": e.text(), "code": e.exit_code()}));
            ExitCode::from(e.exit_code())
        }
    }
}
```

- [ ] **Step 8: Run and review** — `OMARCHY_AUTH_PROMPTS_TEST=1 cargo test --workspace` → PASS (67 tests: 44 in `keys`, 6 `cli` unit, 17 integration); also `cargo test -p auth-prompts-fido2 -- --test-threads=1` → PASS (the fd-3 edge case in `with_pin` shows up deterministically there); `make gate`; `resolve_gate.sh --run boot/bins/auth-prompts-fido2` → 0; `rust-reviewer` on `main.rs`.

- [ ] **Step 9: Commit**

```bash
git add boot/bins/auth-prompts-fido2 boot/Cargo.lock
git commit -m "M4: auth-prompts-fido2 (list, info, retries, probe, secret), exact exit codes, SIGTERM cancel"
```

---

### Phase 1C: Python side and the laptop proof (Tasks 6–7)

Task 7 needs the user at the laptop with each key in turn. **If the proof fails, Phase 2 is not started.**

#### Task 6: The Python side knows the helper

**Files:**

- Modify: `lib/names.py`, `lib/settings.py:28-37`, `tests/conftest.py:33-45`
- Test: `tests/test_names.py`, `tests/test_settings.py`

**Interfaces:**

- Produces: `names.FRIENDLY["auth-prompts-fi"] == "security-key reader"`, `"auth-prompts-fi" in names.LIBFIDO2`; `settings.TOOLS["auth-prompts-fido2"] == (str(<repo>/bin/auth-prompts-fido2), "OMARCHY_AUTH_PROMPTS_FIDO2")`.

- [ ] **Step 0: Check the branch is current, and load the Python rules.** `m4-boot-unlock` must contain `master` (Phase 0 merged the C2 session's `82af7e3` key recovery, `dc67919`, `6188234` `confirm_scan` row in `lib/settings.py`): `git merge-base --is-ancestor master HEAD`, else `git merge master`. Then read the writing-python skill (`/mnt/workspace/workspaces/agent-plugins/marketplace/plugins/writing-python/skills/writing-python/SKILL.md`): this repo's `pyproject.toml` already adopts its strict config (ruff + basedpyright `strict`), so `make gate` is the gate.

- [ ] **Step 1: Failing tests.** In `tests/test_names.py` add a row to the parametrized table:

```python
(
    (
        "auth-prompts-fi",
        "security-key reader",
        "security-key reader (auth-prompts-fi, pid 4120)",
    ),
)
```

and a test:

```python
def test_helper_is_a_libfido2_program() -> None:
    assert names.is_libfido2("auth-prompts-fi")
```

In `tests/test_settings.py`:

```python
def test_fido2_helper_tool_is_stubbable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    stub = tmp_path / "helper"
    stub.write_text("#!/bin/sh\n")
    stub.chmod(0o755)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_FIDO2", str(stub))
    assert settings.tool("auth-prompts-fido2") == str(stub)
    assert settings.TOOLS["auth-prompts-fido2"][0].endswith("/bin/auth-prompts-fido2")
```

(Check the existing `test_settings.py` for how other tools are tested and copy its exact fixtures/imports.)

- [ ] **Step 2: Run → fail.** `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_names.py tests/test_settings.py`

- [ ] **Step 3: Implement.** `lib/names.py`: add `"auth-prompts-fi": "security-key reader",` to `FRIENDLY` and `"auth-prompts-fi"` to `LIBFIDO2`, with a comment: `# auth-prompts-fido2 (M4), truncated to 15 by the kernel; takes the libfido2 device lock`. `lib/settings.py` `TOOLS`:

```python
    "auth-prompts-fido2": (str(Path(__file__).resolve().parent.parent / "bin/auth-prompts-fido2"),
                           "OMARCHY_AUTH_PROMPTS_FIDO2"),
```

`tests/conftest.py`: add `"OMARCHY_AUTH_PROMPTS_FIDO2",` and `"OMARCHY_AUTH_PROMPTS_FIDO2_FAKE",` to `TEST_VARS`.

- [ ] **Step 4: `make gate && make test` → PASS** (the existing test that iterates `settings.TOOLS` must still pass with the new entry). `lib/key_recovery.py` (from the C2 session) needs no change: its `idle()` refuses while **any** process holds or has open a FIDO node (`fido_locks`), whatever its name, so a running `auth-prompts-fido2` blocks a port reset, which is correct; `tests/test_key_recovery.py` already covers "an opener present → not idle".
- [ ] **Step 4b: Review** — dispatch the writing-python `python-reviewer` agent on the changed Python files with the gate output; fix what it reports, rerun the gate.

- [ ] **Step 5: Commit**

```bash
git add lib/names.py lib/settings.py tests/conftest.py tests/test_names.py tests/test_settings.py
git commit -m "M4: names.py and settings.py know auth-prompts-fido2"
```

---

#### Task 7: The laptop proof (stop-gate for everything after)

**Files:**

- Create: `tools/fido2-luks-proof` (mode 0755)
- Modify: `machines/omarchy-legion-laptop.md`

**Proves:** a LUKS2 slot made by `systemd-cryptenroll --fido2-with-client-pin=yes` opens with `auth-prompts-fido2 secret`'s passphrase; `probe` finds the credential on the enrolled key and not on the other, both without a touch.

- [ ] **Step 1: The tool** (`shellcheck`-clean):

```bash
#!/usr/bin/env bash
# fido2-luks-proof: does auth-prompts-fido2's secret open a LUKS2 slot that systemd-cryptenroll made?
#
# Run by the user, in their own terminal, with exactly ONE security key plugged in and no pkexec,
# sudo or SSH login waiting on the key. Works only on a throwaway 64 MiB file in a fresh temporary
# directory, with a random throwaway passphrase; never touches a disk. The PIN is read without echo
# and handed to the helper on a pipe; the computed passphrase goes from the helper straight into
# `cryptsetup --test-passphrase` through a pipe and is never printed or written.
#
#   fido2-luks-proof            enroll a scratch slot with the plugged-in key, then open it
#   fido2-luks-proof --other    (after swapping keys) the other key must NOT be found, no touch
#   fido2-luks-proof --self-test  check the PIN is read exactly as typed (no key needed)
#
# Exit 0: PASS. Anything else: FAIL, with the failing step named.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
helper=${AUTH_PROMPTS_FIDO2:-$here/auth-prompts-fido2}
py=/usr/bin/python3
state=${XDG_RUNTIME_DIR:?XDG_RUNTIME_DIR not set}/fido2-luks-proof

step() { printf '\n== %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'PASS: %s\n' "$*"; }
# The PIN exactly as typed: no IFS trimming of leading/trailing spaces or tabs, no backslash
# processing, no echo. Sets $pin.
read_pin() { IFS= read -r -s "$@" pin; }

if [[ ${1:-} == --self-test ]]; then
  got=$(printf ' 1 2\t3\\ \n' | { read_pin; printf '%s|' "$pin"; })
  [[ $got == $' 1 2\t3\\ |' ]] || fail "self-test: PIN not preserved: [$got]"
  pass "PIN read keeps spaces, tabs and backslashes"
  exit 0
fi

[[ ${OMARCHY_AUTH_PROMPTS_TEST:-} == 1 ]] && fail "test mode is set; this tool only runs against a real key"
[[ -x $helper ]] || fail "helper not found at $helper"

step "nothing else may be using the key"
if pgrep -x pkexec >/dev/null || pgrep -x sudo >/dev/null || pgrep -x ssh-sk-helper >/dev/null; then
  fail "a pkexec, sudo or SSH login is running; finish it first"
fi
devices=$("$helper" list) || fail "helper list"
count=$($py -I -c 'import json,sys; print(len(json.load(sys.stdin)))' <<<"$devices")
[[ $count == 1 ]] || fail "exactly one security key must be plugged in (found $count)"
# list keeps keys whose read failed (with an "error"): refuse rather than guess.
$py -I -c 'import json,sys; sys.exit(any("error" in d for d in json.load(sys.stdin)))' <<<"$devices" \
  || fail "the key did not answer cleanly: $devices"
dev=$($py -I -c 'import json,sys; print(json.load(sys.stdin)[0]["path"])' <<<"$devices")
aaguid=$($py -I -c 'import json,sys; print(json.load(sys.stdin)[0]["aaguid"])' <<<"$devices")
pass "one key: $dev (aaguid $aaguid)"

step "the key answers normally (a wedged key, e.g. 'CTAP channel busy', needs a replug first)"
info=$("$helper" info --device "$dev") || fail "the key did not answer; unplug it, plug it back in, rerun"
retries=$($py -I -c 'import json,sys; print(json.load(sys.stdin)["pin_retries"])' <<<"$info")
[[ $retries =~ ^[0-9]+$ ]] || fail "no PIN retry count from the key ($retries); replug and rerun"
(( retries > 3 )) || fail "only $retries PIN tries left on this key; don't spend them here"
pass "key healthy, $retries PIN tries left"

if [[ ${1:-} == --other ]]; then
  [[ -f $state/probe.json ]] || fail "run without --other first (no saved probe)"
  step "probe the saved credential against this key (no touch)"
  out=$("$helper" probe --device "$dev" <"$state/probe.json") || fail "probe errored"
  [[ $out == '{"present":false}' ]] || fail "the other key claims the credential: $out"
  pass "the other key is told apart without a touch"
  rm -rf "$state"
  exit 0
fi

rm -rf "$state"
mkdir -p "$state" && chmod 700 "$state"
work=$(mktemp -d "$state/work.XXXXXX")
trap 'shred -u "$work"/pass "$work"/token.json 2>/dev/null || true; rm -rf "$work"' EXIT

step "scratch LUKS2 file with a random throwaway passphrase"
truncate -s 64M "$work/img"
head -c 32 /dev/urandom | base64 | tr -d '\n' >"$work/pass"
cryptsetup luksFormat --type luks2 --batch-mode --key-file "$work/pass" "$work/img" \
  || fail "luksFormat on a file (if it needs root here, stop and decide with the user)"
pass "formatted"

step "systemd-cryptenroll: PIN slot on this key (type the key's PIN, then touch it)"
systemd-cryptenroll --fido2-device="$dev" --fido2-with-client-pin=yes \
  --unlock-key-file="$work/pass" "$work/img" || fail "systemd-cryptenroll"
pass "enrolled"

step "read the token systemd wrote"
cryptsetup token export --token-id 0 "$work/img" >"$work/token.json" || fail "token export"
$py -I - "$work/token.json" "$work/slot.json" "$work/probe.json" "$work/keyslot" <<'PY' || fail "token parse"
import json, sys
t = json.load(open(sys.argv[1]))
assert t["type"] == "systemd-fido2", t["type"]
slot = {
    "rp": t.get("fido2-rp", "io.systemd.cryptsetup"),
    "credential": t["fido2-credential"],
    "salt": t["fido2-salt"],
    "client_pin_required": t["fido2-clientPin-required"],
    "up_required": t["fido2-up-required"],
    "uv_required": t.get("fido2-uv-required"),
}
json.dump(slot, open(sys.argv[2], "w"))
json.dump({"rp": slot["rp"], "credential": slot["credential"]}, open(sys.argv[3], "w"))
open(sys.argv[4], "w").write(t["keyslots"][0])
print(f"keyslot {t['keyslots'][0]}, clientPin {slot['client_pin_required']}, up {slot['up_required']}, uv {slot['uv_required']}")
PY
pass "token read"

step "probe: the credential is on this key (no touch)"
out=$("$helper" probe --device "$dev" <"$work/probe.json") || fail "probe errored"
[[ $out == '{"present":true}' ]] || fail "probe says $out"
pass "found without a touch"

step "secret: type the PIN again (not shown), then touch the key"
read_pin -p "PIN: "
echo
set +e
"$helper" secret --device "$dev" --pin-fd 3 3< <(printf '%s' "$pin") <"$work/slot.json" \
  | $py -I -c 'import json,sys; sys.stdout.write(json.load(sys.stdin)["passphrase"])' \
  | cryptsetup open --test-passphrase --key-slot "$(cat "$work/keyslot")" --key-file - "$work/img"
codes=("${PIPESTATUS[@]}")
set -e
unset pin
[[ ${codes[0]} == 0 ]] || fail "helper secret exited ${codes[0]}"
[[ ${codes[2]} == 0 ]] || fail "cryptsetup refused the passphrase (exit ${codes[2]})"
pass "the helper's passphrase opens the slot systemd-cryptenroll made"

cp "$work/probe.json" "$state/probe.json"
printf '\nALL PASS. Now unplug this key, plug in the other one, and run: %s --other\n' "$0"
```

- [ ] **Step 2: Check without a key** — `bash -n tools/fido2-luks-proof && shellcheck tools/fido2-luks-proof`; `tools/fido2-luks-proof --self-test` → `PASS: PIN read keeps spaces, tabs and backslashes` (it fails with a plain `read -s`, checked while writing this plan); `OMARCHY_AUTH_PROMPTS_TEST=1 tools/fido2-luks-proof` must print `FAIL: test mode is set…` (checked before the helper's existence, so it works before `make build-rust`) and create nothing.

- [ ] **Step 3: Ship to the laptop** — `make build-rust`; check `ssh -O check laptop` (reopen only with `yk-ssh -fN laptop`, nothing pending); `ssh laptop pacman -Q libfido2 cryptsetup systemd` (expect libfido2 1.17.0, cryptsetup 2.8.7, systemd 261); `ssh laptop mkdir -p m4-proof && scp bin/auth-prompts-fido2 tools/fido2-luks-proof laptop:m4-proof/`.

- [ ] **Step 4: The user runs it at the laptop** (the tool first checks the key answers normally and has more than 3 PIN tries; a key wedged as on 2026-10-09, "CTAP channel busy", needs a physical replug first), in their own terminal, one key plugged in, nothing pending: `~/m4-proof/fido2-luks-proof`; then swaps keys and runs `~/m4-proof/fido2-luks-proof --other`. Record the PASS/FAIL lines (no secrets) in `machines/omarchy-legion-laptop.md` under "M4 proof (date)".

- [ ] **Step 5: Decide** — both PASS → part 2 may be written. Any FAIL → stop; compare the fake's recorded plan with systemd's source before changing anything. If `luksFormat` or `systemd-cryptenroll` refuses to run on a file without root, stop and decide with the user (never `sudo` from the tool).

- [ ] **Step 6: Commit**

```bash
git add tools/fido2-luks-proof machines/omarchy-legion-laptop.md
git commit -m "M4: laptop proof tool and its result"
```

---

## Phase 2: the boot side (outline; tasks written when 1C's proof passes)

From the spec's build order, steps 1, 3, 4, 5:

1. **Plymouth test first** (decides the design): in a window with the x11 renderer, prove Enter-for-password at the PIN prompt, `watch-keystroke` during the touch wait, and the mechanism that clears an abandoned `ask-for-password` (drop the entry; else restart `plymouthd` + `show-splash`; else console).
2. `unlock-core` crate: the state machine (every transition and race as an event ordering), PIN accounting, the wire protocol (frames, timeouts: 120 s to begin, 30 s to finish), with unit and property tests.
3. `luks` crate (`libcryptsetup-rs` 0.16.1; key path one slot, password paths any slot, `ALLOW_DISCARDS`, log callback) and `plymouth` crate (client calls behind a trait), each with a fake.
4. The coordinator binary (`Type=oneshot`, `RemainAfterExit`, `TimeoutStartSec=infinity`, `TimeoutStopSec=10`, `Restart=on-failure`, `RestartMode=direct`, `KillMode=control-group`), the `--remote` relay, `open-slot`; test-mode integration against fake key/LUKS/Plymouth.
5. The Plymouth theme (auth-prompts style), its own `plymouthd.conf` in the image.
6. initcpio: `auth-prompts-unlock` and `sd-unlock-net` install hooks, the guard drop-in (three cases; exit 1 otherwise), units, device drop-ins (`JobTimeoutSec=infinity`, `BindsTo=` the LUKS partition), guard tests, scratch image builds checked with `lsinitcpio`.
7. **`install.py install --boot` and `--check`** (root through `pkexec-queued`, like `--system`): installs the two initcpio hooks, the guard drop-in, the units and device drop-ins, the theme and its `plymouthd.conf`, `/etc/dropbear-initrd/` (generates the initrd host key if absent, writes `root_key` from `ssh/authorized_keys` with the forced command and options), `/etc/auth-prompts-unlock.conf`, and the post-build check in `/etc/boot/hooks/post.d/`; records every file it replaced for `install.py uninstall --boot`; **never rebuilds the images itself** (that is Phase 5's switch step, after the ways back exist). Because the guard drop-in alone changes the **next** `mkinitcpio` run (any kernel update rebuilds the UKI), a full `--boot` install is itself part of the switch: it must not run before the ways back. So it also has **`--boot --keys-only`**: only `/etc/dropbear-initrd/` (host key if absent, `root_key`), nothing under `/etc/mkinitcpio.conf.d/`, `/etc/initcpio/`, `/etc/systemd/` or `/etc/plymouth/`; `--check` confirms nothing else changed. And `--boot --scratch DIR` writes the drop-in, hooks and config into a scratch copy for a test image, touching nothing live. `--check` reports each piece, whether the built UKI contains them (`lsinitcpio`), `Theme=`, and the absence of `rd.luks` on the kernel line. Tests in test mode against a fake system root, as `--system`'s are.

## Phase 3: `remote-unlock` (outline)

`lib/remote_unlock.py` + `bin/remote-unlock` (stdlib Python, writing-python): key path over `ssh -T` with the framed protocol; password path `ssh -tt` on `/dev/tty`; `--proxy` for the locked-disk check (locked only on 2222, retries, home/away, basement only via a live ControlMaster or after asking, `ConnectTimeout 0`, stdout reserved for the banner, 60 s question timeout, `BatchMode` via `gate.resolve()`); **the remote PIN budget**: before **every** SSH stage (basement login, unlock login, the key's answer, any reconnect) read the key's counter (bounded helper call) and refuse the stage when it is **3 or fewer**, or when this unlock already has **2 wrong PINs** (a per-key record across all stages, since a right PIN resets the key's own counter); one key on the client for the whole unlock (any `list` entry with an `error` refuses); the askpass wrapper re-lists at PIN hand-over and returns the PIN only if there is **still exactly one** FIDO device (a second key plugged in while the card is open, or any `error` entry, refuses), with the **same AAGUID and path**, and its retries **still above 3 and unchanged**; otherwise it returns nothing (no PIN sent); tests include a second key appearing while the card is open; `IdentityAgent none`; tests with fake counters for each stage; its own auth turn only around its key steps (`turns.py` kind `unlock`, `keyuse.ours()`); fake-dropbear tests.

## Phase 4: key reads on the helper, per-machine build, rollout (outline)

`keys.read_info()` over `auth-prompts-fido2 info`, the callers switched, the `[keys] reader` switch **defaulting to `fido2-token`**, equivalence tests in `make test`, `tools/compare-key-readers` for real keys (run by the user); `install.py` builds `boot/` per machine (`cargo build --locked --release`, falls back to `reader = "fido2-token"` without a toolchain), an ELF launcher kind in `verify()`; installed on omarchy-main, then the laptop, then the basement, still on `reader = "fido2-token"`; on each machine the user runs `tools/compare-key-readers` (one key, nothing pending) and only when it matches is that machine flipped to `helper`, followed by `pkexec true`, `sudo true`, `yk-ssh`; a mismatch leaves it on `fido2-token`.

## Phase 5: the machine rollout (outline; the machine plan's steps)

Prerequisites first (machine plan): the router reservation for `.155`; `0407`'s SSH handle on the laptop; the basement's SSH mesh step and `remote-unlock` + its SSH entries on the laptop and the basement; the Bitwarden uploads. Then the machine plan's steps: 3 (laptop rehearsal, with its own ways back and a fresh header backup after), 4 (prepare omarchy-main: **only** `install.py install --boot --keys-only` (the initrd host key and `root_key`) and `--boot --scratch` (drop-in, hooks and config into a scratch copy, a scratch test image checked with `lsinitcpio`); nothing live under `mkinitcpio.conf.d` yet, so a kernel update in between still builds today's image; the host key's **public half is copied to the laptop and the basement over already trusted SSH and pinned there**, which gates step 6), 5 (ways back: the `pre-sd` copy, snapshot, USB stick, kernel updates held), 6 (switch, password only: **now** the full `install.py install --boot`, then rebuild the UKIs, after the ways back exist), 7 (enroll both keys with PIN, user's terminal), 8 (recovery key), 9 (every row of the test matrix), 10 (new header backup, records). Step 0 (header backup) is done.
