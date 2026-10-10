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

### Task 1: Workspace scaffold and the gate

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
```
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

### Task 2: `rules.rs`: validated input, the assertion plan, exit codes (pure)

**Files:**
- Create: `boot/crates/keys/src/rules.rs`
- Modify: `boot/crates/keys/src/lib.rs` (add `pub mod rules;`)

**Interfaces:**
- Produces: `RP`; `RefuseReason(pub &'static str)`; `SlotParams { credential: Vec<u8>, salt: [u8; 32], client_pin_required: bool, up_required: bool, uv_required: Option<bool> }`; `parse_slot(&str) -> Result<SlotParams, RefuseReason>`; `parse_probe(&str) -> Result<Vec<u8>, RefuseReason>`; `Opt { Omit, False, True }`; `DeviceOptions { up, uv, client_pin }` with `Default` (true, false, false) and `from_pairs(&[(String, bool)])`; `Plan { up: Opt, uv: Opt, send_pin: bool, hmac: bool }`; `secret_plan(DeviceOptions, &SlotParams) -> Plan`; `probe_plan(DeviceOptions) -> Plan`; `exit_code_for_fido(i32) -> u8`.

- [ ] **Step 1: Write the failing tests** — the test module at the bottom of `rules.rs`:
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
    pub up: Opt,
    pub uv: Opt,
    pub send_pin: bool,
    pub hmac: bool,
}

#[must_use]
pub fn secret_plan(dev: DeviceOptions, p: &SlotParams) -> Plan {
    Plan {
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

### Task 3: `sysfs.rs`: which hidraw nodes are FIDO keys (no device opened)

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

### Task 4: `Info`/`KeyError`, the libfido2 wrapper, and the fake backend

**Files:**
- Modify: `boot/crates/keys/src/lib.rs` (full content below)
- Create: `boot/crates/keys/src/ffi.rs`, `boot/crates/keys/src/backend.rs`

**Interfaces:**
- Consumes: `rules::{Opt, Plan, SlotParams, DeviceOptions, RP, secret_plan, probe_plan, exit_code_for_fido}` (Task 2).
- Produces: `keys::classify(i32, bool) -> Result<(), KeyError>`; `keys::Info { path, aaguid, fw, pin_retries: Option<i32>, uv_retries: Option<i32>, client_pin: Option<bool>, bio: bool }` (`Serialize`) with `Info::from_parts`; `keys::KeyError { Fido(i32), Deadline, Cancelled, NotFound, Refused(&'static str) }` with `exit_code()` and `text()`; `trait Backend { info, probe, secret }`; `RealBackend { timeout_ms, cancel }`; `FakeBackend::open(&Path, i32, &'static AtomicBool)` and `calls()`; `backend_from_env(i32, &'static AtomicBool) -> Result<Box<dyn Backend>, KeyError>`; `backend::{TEST_VAR, FAKE_VAR}`.

The fake's file (tests write it and read it back):
```json
{
  "devices": {
    "/dev/hidraw9": {
      "aaguid": "ff4dac45ede84ec2aced2c9ebf1bc0f3", "fw": 328707,
      "options": [["rk", true], ["up", true], ["clientPin", true]],
      "pin_retries": 8, "uv_retries": null, "pin": "1234",
      "credentials": {"AQID": "<base64 of the 32-byte secret>"},
      "hang": false, "locked": false
    }
  },
  "calls": []
}
```

`hang`: waits until SIGTERM (pending) or the deadline; `locked`: models a second caller on the flock (waits the deadline, then `Deadline`); `stuck_open`: models `fido_dev_open` stuck in its flock retries (ignores cancel and timeout; only the binary's hard deadline ends it); wrong PIN decrements and writes back, right PIN resets to 8, `pin_retries <= 0` → `PIN_BLOCKED`; every `probe`/`secret` appends `{op, path, plan, clientdata_hash_zero}` (plan from `rules`, so recorded inputs are what the real backend sends); never records PIN or secret bytes.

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
          "pin":"1234","credentials":{{"AQID":"{SECRET}"}},"hang":false,"locked":false}}}},"calls":[]}}"#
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
            json!({"up": "True", "uv": "Omit", "send_pin": true, "hmac": true})
        );
        assert_eq!(last["clientdata_hash_zero"], json!(true));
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
            json!({"up": "False", "uv": "Omit", "send_pin": false, "hmac": false})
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

- [ ] **Step 4: `ffi.rs`** — the only `unsafe` in the crate; every block has a `// SAFETY:` comment (clippy's `undocumented_unsafe_blocks` needs the exact `SAFETY:` prefix). Names are the bindgen ones (verified: `fido_opt_t_FIDO_OPT_*`, `fido_sigset_t = sigset_t`, `FIDO_DISABLE_U2F_FALLBACK = 2`, `FIDO_EXT_HMAC_SECRET = 1`). The PIN goes to libfido2 as a NUL-terminated `Zeroizing<Vec<u8>>` (a `CString` can't be zeroized). Timeout and sigmask are set before `fido_dev_open`. Every call ends through `finish()` (cancel or transport failure → `CTAPHID_CANCEL`, exit 6). `info()` asks both retry counts as `fido2-token -I` does. This module is exercised only by the laptop proof (Task 7); no test opens a device.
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
        // Timeout and sigmask first: libfido2 stores both in the handle and uses them during the
        // open's own CTAPHID_INIT exchange.
        // SAFETY: `me.dev` is a live handle; the timeout is a plain integer in milliseconds.
        check(unsafe { f::fido_dev_set_timeout(me.dev, timeout_ms) })?;
        me.unblock_sigterm_during_waits()?;
        // SAFETY: `me.dev` is a live handle from fido_dev_new; `c` is NUL-terminated and outlives
        // the call.
        let r = unsafe { f::fido_dev_open(me.dev, c.as_ptr()) };
        me.finish(r)?;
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
        let zero_hash = [0u8; 32];
        let out = (|| {
            // SAFETY: (all calls in this block) `a` is a live assertion; every pointer passed
            // (hash, salt, rp, credential) is valid for the length given and outlives the call;
            // libfido2 copies what it keeps.
            unsafe {
                check(f::fido_assert_set_clientdata_hash(
                    a,
                    zero_hash.as_ptr(),
                    zero_hash.len(),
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
    json!({"up": opt_name(p.up), "uv": opt_name(p.uv), "send_pin": p.send_pin, "hmac": p.hmac})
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

    fn store(&self, v: &Value) -> Result<(), KeyError> {
        std::fs::write(&self.file, v.to_string())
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
    fn device(&self, path: &str) -> Result<(Value, Value), KeyError> {
        let all = self.load()?;
        let dev = all["devices"]
            .get(path)
            .cloned()
            .ok_or(KeyError::NotFound)?;
        let deadline = Duration::from_millis(u64::try_from(self.timeout_ms).unwrap_or(0));
        if dev["stuck_open"].as_bool() == Some(true) {
            // Models fido_dev_open stuck in its flock retries: ignores cancel and the timeout;
            // only the binary's hard deadline ends it.
            loop {
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        if dev["locked"].as_bool() == Some(true) {
            std::thread::sleep(deadline);
            return Err(KeyError::Deadline);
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
        Ok((all, dev))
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

    fn record(&self, mut all: Value, op: &str, path: &str, plan: Plan) -> Result<Value, KeyError> {
        if let Some(calls) = all["calls"].as_array_mut() {
            calls.push(json!({"op": op, "path": path, "plan": plan_json(plan), "clientdata_hash_zero": true}));
        }
        self.store(&all)?;
        Ok(all)
    }
}

impl Backend for FakeBackend {
    fn info(&self, path: &str) -> Result<Info, KeyError> {
        let (_, dev) = self.device(path)?;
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
        let (all, dev) = self.device(path)?;
        let plan = probe_plan(DeviceOptions::from_pairs(&Self::options(&dev)));
        self.record(all, "probe", path, plan)?;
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
        let (all, dev) = self.device(path)?;
        let plan = secret_plan(DeviceOptions::from_pairs(&Self::options(&dev)), p);
        let mut all = self.record(all, "secret", path, plan)?;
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
            all["devices"][path]["pin_retries"] = json!(new);
            self.store(&all)?;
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
    if std::env::var(TEST_VAR).as_deref() == Ok("1") {
        let file = std::env::var_os(FAKE_VAR).ok_or(KeyError::NotFound)?;
        return Ok(Box::new(FakeBackend::open(
            Path::new(&file),
            timeout_ms,
            cancel,
        )?));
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

### Task 5: The `auth-prompts-fido2` binary

**Files:**
- Modify: `boot/bins/auth-prompts-fido2/src/main.rs` (full content below)
- Create: `boot/bins/auth-prompts-fido2/tests/cli.rs`

**Interfaces:**
- Consumes: `keys::{KeyError, backend_from_env, backend::{TEST_VAR, FAKE_VAR}, rules::{parse_probe, parse_slot}, sysfs::{fido_nodes, SYSFS_HIDRAW, DEV_DIR}}`.
- Produces — the CLI contract parts 2–4 call:
  - `--version` → `{"version":"0.1.0"}`
  - `list [--timeout-ms N]` → one entry per sysfs FIDO node (test mode: the fake's devices), one device open at a time: an `Info`, or `{"path", "error", "code"}` for a node whose read failed (never omitted)
  - `info --device P`; `retries --device P` → `{"pin_retries": N|null}`
  - `probe --device P` (stdin `{rp, credential}`) → `{"present": bool}`
  - `secret --device P --pin-fd N` (stdin slot JSON; PIN from fd N ≥ 3, max 256 bytes, one trailing `\n` stripped) → `{"passphrase": "<44-char base64>"}`
  - exit codes and stderr JSON as in Global Constraints

- [ ] **Step 1: Failing tests** — `tests/cli.rs` (14 tests; covers Review Focus 1, 3 and 5, a key that fails during `list` (still listed), a stuck open ended by the hard deadline, and a closed `--pin-fd`, refused with exit 2, not an abort):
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

fn fake(tag: &str, pin: &str, hang: bool, locked: bool) -> PathBuf {
    let d = std::env::temp_dir().join(format!("fido2-cli-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("mkdir");
    let f = d.join("fake.json");
    let body = serde_json::json!({
        "devices": {"/dev/hidraw9": {
            "aaguid": "ff4dac45ede84ec2aced2c9ebf1bc0f3", "fw": 328_707,
            "options": [["rk", true], ["up", true], ["clientPin", true]],
            "pin_retries": 8, "uv_retries": null, "pin": pin,
            "credentials": {"AQID": SECRET}, "hang": hang, "locked": locked}},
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
    let f = fake("ok", "1234", false, false);
    let o = secret_with_pin(&f, b"1234");
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(json(&o.stdout)["passphrase"], SECRET);
    assert_eq!(o.stderr, b"");
}

#[test]
fn test_wrong_pin_exit_3_and_counter_drops() {
    let f = fake("wrong", "1234", false, false);
    assert_eq!(secret_with_pin(&f, b"0000").status.code(), Some(3));
    assert_eq!(pin_retries(&f), 7);
}

#[test]
fn test_pin_fd_strips_one_newline_only() {
    let f = fake("nl", "1234", false, false);
    assert_eq!(secret_with_pin(&f, b"1234\n").status.code(), Some(0));
    assert_eq!(secret_with_pin(&f, b"1234\n\n").status.code(), Some(3));
    let u = fake("utf8", "pä55", false, false);
    assert_eq!(
        secret_with_pin(&u, "pä55".as_bytes()).status.code(),
        Some(0)
    );
}

#[test]
fn test_refused_input_exit_2_and_key_untouched() {
    let f = fake("refuse", "1234", false, false);
    let mut cmd = command(&f, &["secret", "--device", "/dev/hidraw9", "--pin-fd", "3"]);
    with_pin(&mut cmd, b"1234");
    let o = run(cmd, &SLOT.replace("io.systemd.cryptsetup", "evil.example"));
    assert_eq!(o.status.code(), Some(2));
    let calls = json(std::fs::read(&f).expect("fake").as_slice())["calls"].clone();
    assert_eq!(calls, serde_json::json!([]));
}

#[test]
fn test_deadline_on_hanging_device() {
    let f = fake("hang", "1234", true, false);
    let start = Instant::now();
    let mut cmd = command(
        &f,
        &["info", "--device", "/dev/hidraw9", "--timeout-ms", "300"],
    );
    cmd.stdin(Stdio::null());
    let o = cmd.output().expect("run");
    assert_eq!(o.status.code(), Some(6));
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(json(&o.stderr)["code"], 6);
}

#[test]
fn test_sigterm_cancels_and_exits_6() {
    let f = fake("term", "1234", true, false);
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
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[test]
fn test_second_caller_times_out_cleanly() {
    let f = fake("lock", "1234", false, true);
    let mut cmd = command(
        &f,
        &["info", "--device", "/dev/hidraw9", "--timeout-ms", "300"],
    );
    cmd.stdin(Stdio::null());
    assert_eq!(cmd.output().expect("run").status.code(), Some(6));
    let g = fake("lock2", "1234", false, false);
    assert_eq!(pin_retries(&g), 8);
}

#[test]
fn test_probe_present_and_absent() {
    let f = fake("probe", "1234", false, false);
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
    let f = fake("list", "1234", false, false);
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
        "pin": "1234", "credentials": {}, "hang": false, "locked": false});
    let mut failing = healthy.clone();
    failing["locked"] = serde_json::json!(true);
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
    let f = fake("stuck", "1234", false, false);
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
        start.elapsed() < Duration::from_secs(5),
        "hard deadline is timeout + 2 s"
    );
    assert_eq!(json(&o.stderr)["code"], 6);
}

#[test]
fn test_closed_pin_fd_is_refused_not_aborted() {
    let f = fake("closedfd", "1234", false, false);
    let o = run(
        command(&f, &["secret", "--device", "/dev/hidraw9", "--pin-fd", "9"]),
        SLOT,
    );
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn test_secret_never_on_stderr() {
    let f = fake("stderr", "1234", false, false);
    for pin in [&b"0000"[..], b"1234"] {
        let o = secret_with_pin(&f, pin);
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(!err.contains("1234") && !err.contains(SECRET), "{err}");
    }
}
```

- [ ] **Step 2: Run** — `cd boot && OMARCHY_AUTH_PROMPTS_TEST=1 cargo test -p auth-prompts-fido2` → fail (stub main).

- [ ] **Step 3: Implement `main.rs`**:
```rust
//! auth-prompts-fido2: one key, one operation, JSON in and out.
//!
//! `list`, `info --device P`, `retries --device P`, `probe --device P` (stdin `{rp, credential}`),
//! `secret --device P --pin-fd N` (stdin slot JSON). Exit codes: see `keys::rules`.

use base64::Engine as _;
use keys::rules::{parse_probe, parse_slot};
use keys::sysfs::{DEV_DIR, SYSFS_HIDRAW, fido_nodes};
use keys::{KeyError, backend_from_env};
use serde_json::{Value, json};
use std::io::{Read as _, Write as _};
use std::os::fd::FromRawFd as _;
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroizing;

static CANCEL: AtomicBool = AtomicBool::new(false);
const STDIN_MAX: u64 = 16 * 1024;
const PIN_MAX: u64 = 256;
/// Seconds past the libfido2 timeout before the hard deadline fires. Covers what that timeout
/// doesn't: `fido_dev_open`'s flock retries while another program holds the key.
const HARD_GRACE_S: u32 = 2;
const DEADLINE_MSG: &[u8] = b"{\"code\":6,\"error\":\"timed out (hard deadline)\"}\n";

extern "C" fn on_sigalrm(_: libc::c_int) {
    // SAFETY: write(2) and _exit(2) are async-signal-safe; the message is a static byte string.
    unsafe {
        libc::write(2, DEADLINE_MSG.as_ptr().cast(), DEADLINE_MSG.len());
        libc::_exit(6);
    }
}

/// (Re)arms the hard deadline for one device operation of `timeout_ms`.
fn arm_deadline(timeout_ms: i32) {
    let secs = u32::try_from(timeout_ms.max(0)).unwrap_or(0).div_ceil(1000) + HARD_GRACE_S;
    // SAFETY: alarm(2) only (re)sets this process's SIGALRM timer.
    unsafe { libc::alarm(secs) };
}

extern "C" fn on_sigterm(_: libc::c_int) {
    // Only an atomic store: async-signal-safe.
    CANCEL.store(true, Ordering::SeqCst);
}

/// Blocks SIGTERM for the whole process (device waits unblock it, see `keys::ffi`) and installs a
/// handler that only sets `CANCEL`.
fn setup_signals() {
    // SAFETY: sigset_t and sigaction are plain data, fully initialised by sigemptyset and the
    // field writes below before use; the handler only stores to an atomic.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut set);
        libc::sigaddset(&raw mut set, libc::SIGTERM);
        libc::pthread_sigmask(libc::SIG_BLOCK, &raw const set, std::ptr::null_mut());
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

struct Args {
    command: String,
    device: Option<String>,
    pin_fd: Option<i32>,
    timeout_ms: Option<i32>,
}

fn parse_args(mut it: impl Iterator<Item = String>) -> Result<Args, KeyError> {
    let command = it.next().ok_or(KeyError::Refused("no subcommand"))?;
    let mut a = Args {
        command,
        device: None,
        pin_fd: None,
        timeout_ms: None,
    };
    while let Some(flag) = it.next() {
        let value = it.next().ok_or(KeyError::Refused("flag without a value"))?;
        match flag.as_str() {
            "--device" => a.device = Some(value),
            "--pin-fd" => {
                a.pin_fd = Some(value.parse().map_err(|_| KeyError::Refused("--pin-fd"))?);
            }
            "--timeout-ms" => {
                a.timeout_ms = Some(
                    value
                        .parse()
                        .map_err(|_| KeyError::Refused("--timeout-ms"))?,
                );
            }
            _ => return Err(KeyError::Refused("unknown flag")),
        }
    }
    Ok(a)
}

fn read_stdin() -> Result<String, KeyError> {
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

/// The PIN from fd `fd`: at most 256 bytes, exactly one trailing newline removed.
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
    let mut pin = Zeroizing::new(Vec::new());
    f.take(PIN_MAX + 1)
        .read_to_end(&mut pin)
        .map_err(|_| KeyError::Refused("PIN fd unreadable"))?;
    if pin.len() as u64 > PIN_MAX {
        return Err(KeyError::Refused("PIN too long"));
    }
    if pin.last() == Some(&b'\n') {
        pin.pop();
    }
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
            // One device at a time, and **every** node is listed: a key whose read fails appears
            // with an error instead of vanishing, so "exactly one key" checks can't be fooled.
            let entries: Vec<Value> = paths
                .iter()
                .map(|p| {
                    arm_deadline(short);
                    match b.info(p) {
                        Ok(i) => serde_json::to_value(i).unwrap_or(Value::Null),
                        Err(e) => json!({"path": p, "error": e.text(), "code": e.exit_code()}),
                    }
                })
                .collect();
            Ok(Output::Json(Value::Array(entries)))
        }
        "info" => {
            arm_deadline(short);
            let i = backend_from_env(short, &CANCEL)?.info(device(a)?)?;
            serde_json::to_value(i)
                .map(Output::Json)
                .map_err(|_| KeyError::Refused("serialise"))
        }
        "retries" => {
            arm_deadline(short);
            let i = backend_from_env(short, &CANCEL)?.info(device(a)?)?;
            Ok(Output::Json(json!({"pin_retries": i.pin_retries})))
        }
        "probe" => {
            let cred = parse_probe(&read_stdin()?).map_err(|r| KeyError::Refused(r.0))?;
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

/// Writes the passphrase line straight to fd 1: no `Value::String` copy, no stdout buffer copy.
fn write_passphrase(p: &str) -> std::io::Result<()> {
    // SAFETY: fd 1 is our stdout for the whole process; ManuallyDrop keeps it from being closed.
    let mut out = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(1) });
    out.write_all(b"{\"passphrase\":\"")?;
    out.write_all(p.as_bytes())?;
    out.write_all(b"\"}\n")
}

fn main() -> ExitCode {
    setup_signals();
    let result = parse_args(std::env::args().skip(1)).and_then(|a| run(&a));
    match result {
        Ok(Output::Json(v)) => {
            println!("{v}");
            ExitCode::SUCCESS
        }
        Ok(Output::Passphrase(p)) => match write_passphrase(&p) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::from(1),
        },
        Err(e) => {
            eprintln!("{}", json!({"error": e.text(), "code": e.exit_code()}));
            ExitCode::from(e.exit_code())
        }
    }
}
```

- [ ] **Step 4: Run** — `OMARCHY_AUTH_PROMPTS_TEST=1 cargo test --workspace` → PASS (32 tests); also `cargo test -p auth-prompts-fido2 -- --test-threads=1` → PASS (the fd-3 edge case in `with_pin` shows up deterministically there); `make gate`; `resolve_gate.sh --run boot/bins/auth-prompts-fido2` → 0; `rust-reviewer` on `main.rs`.

- [ ] **Step 5: Commit**
```bash
git add boot/bins/auth-prompts-fido2 boot/Cargo.lock
git commit -m "M4: auth-prompts-fido2 (list, info, retries, probe, secret), exact exit codes, SIGTERM cancel"
```

---

### Task 6: The Python side knows the helper

**Files:**
- Modify: `lib/names.py`, `lib/settings.py:28-37`, `tests/conftest.py:33-45`
- Test: `tests/test_names.py`, `tests/test_settings.py`

**Interfaces:**
- Produces: `names.FRIENDLY["auth-prompts-fi"] == "security-key reader"`, `"auth-prompts-fi" in names.LIBFIDO2`; `settings.TOOLS["auth-prompts-fido2"] == (str(<repo>/bin/auth-prompts-fido2), "OMARCHY_AUTH_PROMPTS_FIDO2")`.

- [ ] **Step 1: Failing tests.** In `tests/test_names.py` add a row to the parametrized table:
```python
    ("auth-prompts-fi", "security-key reader", "security-key reader (auth-prompts-fi, pid 4120)"),
```
and a test:
```python
def test_helper_is_a_libfido2_program() -> None:
    assert names.is_libfido2("auth-prompts-fi")
```
In `tests/test_settings.py`:
```python
def test_fido2_helper_tool_is_stubbable(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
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

- [ ] **Step 4: `make gate && make test` → PASS** (the existing test that iterates `settings.TOOLS` must still pass with the new entry).

- [ ] **Step 5: Commit**

```bash
git add lib/names.py lib/settings.py tests/conftest.py tests/test_names.py tests/test_settings.py
git commit -m "M4: names.py and settings.py know auth-prompts-fido2"
```

---

### Task 7: The laptop proof (stop-gate for everything after)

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

[[ -x $helper ]] || fail "helper not found at $helper"
[[ ${OMARCHY_AUTH_PROMPTS_TEST:-} == 1 ]] && fail "test mode is set; this tool only runs against a real key"

step "nothing else may be using the key"
if pgrep -x pkexec >/dev/null || pgrep -x sudo >/dev/null || pgrep -f ssh-sk-helper >/dev/null; then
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
read -rsp "PIN: " pin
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

- [ ] **Step 2: Check without a key** — `bash -n tools/fido2-luks-proof && shellcheck tools/fido2-luks-proof`; `OMARCHY_AUTH_PROMPTS_TEST=1 tools/fido2-luks-proof` must print `FAIL: test mode is set…` and create nothing.

- [ ] **Step 3: Ship to the laptop** — `make build-rust`; check `ssh -O check laptop` (reopen only with `yk-ssh -fN laptop`, nothing pending); `ssh laptop pacman -Q libfido2 cryptsetup systemd` (expect libfido2 1.17.0, cryptsetup 2.8.7, systemd 261); `ssh laptop mkdir -p m4-proof && scp bin/auth-prompts-fido2 tools/fido2-luks-proof laptop:m4-proof/`.

- [ ] **Step 4: The user runs it at the laptop**, in their own terminal, one key plugged in, nothing pending: `~/m4-proof/fido2-luks-proof`; then swaps keys and runs `~/m4-proof/fido2-luks-proof --other`. Record the PASS/FAIL lines (no secrets) in `machines/omarchy-legion-laptop.md` under "M4 proof (date)".

- [ ] **Step 5: Decide** — both PASS → part 2 may be written. Any FAIL → stop; compare the fake's recorded plan with systemd's source before changing anything. If `luksFormat` or `systemd-cryptenroll` refuses to run on a file without root, stop and decide with the user (never `sudo` from the tool).

- [ ] **Step 6: Commit**
```bash
git add tools/fido2-luks-proof machines/omarchy-legion-laptop.md
git commit -m "M4: laptop proof tool and its result"
```

