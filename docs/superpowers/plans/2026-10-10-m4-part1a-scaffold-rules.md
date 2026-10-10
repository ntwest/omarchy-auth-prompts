# M4 part 1A: scaffold, rules, sysfs (Tasks 1–3)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

Part of [M4 part 1](2026-10-10-m4-part1-key-helper.md) (read it first: Global Constraints and Review Focus apply to every task here). Next: [1B](2026-10-10-m4-part1b-device-helper.md).

**Stop after this chunk** for review. Pure code only: nothing here opens a device or needs root.

---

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

