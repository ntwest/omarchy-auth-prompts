# M4 part 1B: the libfido2 wrapper and the helper binary (Tasks 4–5)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

Part of [M4 part 1](2026-10-10-m4-part1-key-helper.md) (read it first: Global Constraints and Review Focus apply to every task here). Previous: [1A](2026-10-10-m4-part1a-scaffold-rules.md). Next: [1C](2026-10-10-m4-part1c-python-proof.md).

**Stop after this chunk** for review. The one `unsafe` module (`ffi.rs`) is here: review it hardest. Tests use the fake backend only.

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

