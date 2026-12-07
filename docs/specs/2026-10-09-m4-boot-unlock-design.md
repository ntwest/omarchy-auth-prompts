---
kind: spec
status: draft
owner: ntw
created: 2026-10-09
last_verified: 2026-12-05
---

# M4: unlock the disk at boot with a key, the password, or from another machine

Design v1, 2026-10-09, branch `m4-boot-unlock`. Status (2026-12-05): draft, not built; the planned shape is drawn in [boot unlock](../architecture/boot-unlock.md). Implements the machine plan
machine-configuration-omarchy-main `docs/plans/2026-10-09-systemd-boot-unlock.md` (the **plan**
below), which went through two internal reviews, a red team and five outside passes. The plan
holds the behaviour, the boot-image files and the test matrix; this spec holds how it is built
here: components, interfaces, the state machine, the wire protocol, test mode, and the gates. Where
the two disagree, the plan wins and this spec is fixed.

## Goal

At boot omarchy-main's root (`32d7fa2e-…`) opens with either YubiKey + its PIN, the password, or the
recovery key, at the keyboard; or from the laptop or the basement with the key plugged in **there**
(`remote-unlock omarchy-main`) or the password (`--password`); and plain `ssh omarchy-main` to a
locked tower offers that unlock. The screens look like `ntw.polkit` / `ntw.ssh-askpass`.

## Decisions

| Question | Decision |
| --- | --- |
| Language, boot side | **Rust** (user's choice, 2026-10-09). The boot image has no Python; these parts talk to libfido2 and libcryptsetup directly |
| Language, client side | `remote-unlock` stays **stdlib Python** (repo rule, `/usr/bin/python3`), reusing `gate.py` (`ssh -G`), the turn waiter and `ntw.ssh-askpass`. It never does key work itself: every key operation goes through the Rust `auth-prompts-fido2` |
| Existing Python | Stays Python (Python is on every host anyway; only the boot image lacks it). Its key reads move onto `auth-prompts-fido2` **in this project** (user, 2026-10-09), so one tool reads keys everywhere |
| FIDO2 library | **`libfido2-sys` 0.5.1** (bindgen from the installed `fido.h`, dynamic link to the system **libfido2 1.17.0**, the library systemd's FIDO2 code uses) with **our own small safe wrapper** in `crates/keys` (one `unsafe` module, every block with a `// SAFETY:` comment, ~15 calls). Not `fido2-rs` 0.6.0 (review, verified in its source): it lacks `fido_dev_set_timeout`, `fido_dev_set_sigmask` and `fido_init`, panics (`expect("invalid utf8")`) on odd option strings, has bare `i32` errors, and drags in openssl for a verifier we never call. A pure-Rust CTAP crate was rejected: a second implementation of what must match systemd bit for bit. **Never** call `fido_dev_info_manifest` (it opens every hidraw node without the `flock`, the wedge in `plans/device-contention.md`): devices come from sysfs only. `fido_init(FIDO_DISABLE_U2F_FALLBACK)` once, so a wedged FIDO2 applet is an error, not a silent U2F device. Build needs `clang` (bindgen) |
| LUKS library | **`libcryptsetup-rs` 0.16.1** (MPL-2.0, Red Hat/Stratis, builds against 2.8.7, verified) over the system cryptsetup 2.8.7: token JSON (`token_handle().json_get()`, slots 0..32), `activate_by_passphrase(name, slot, &[u8], ALLOW_DISCARDS)`; `set_log_callback` so libcryptsetup never prints to the console; the "is ours, discards on" check through the sys call (the crate's `get_active_device()` errors on 2.8 flag bits it doesn't know). Fallback if the crate gets in the way: the `cryptsetup` binary with the passphrase on a pipe, no newline |
| Plymouth | Driven through the `plymouth` client (`ask-for-password`, `display-message`, `watch-keystroke`, `--ping`, `quit`), one question outstanding at a time, owned by the coordinator. No libplymouth binding |
| Crate layout | One Cargo workspace `boot/` with a pure core and thin I/O: see Components |
| Lints and gate | `writing-rust` conventions: its `strict-lints.toml` table in the workspace `Cargo.toml`; `make gate` adds `cargo fmt --check` and `cargo clippy --workspace --all-targets --all-features -- -D warnings`; `make test` adds `cargo test --workspace`. `rust-version` set to the toolchain in use (1.99) and checked |
| Toolchain | `rust 1.99.0` through mise, pinned by `boot/rust-toolchain.toml`; `Cargo.lock` committed, dependencies fetched once and built `--locked` (the gate then needs no network). MSRV check `mise exec rust@1.99.0 -- cargo check` (not `cargo +1.99`). Workspace lints: `strict-lints.toml`'s table goes under `[workspace.lints.clippy]`, `[lints] workspace = true` in every crate |
| Distribution | Each machine **builds its own** binaries: `install.py install` runs `mise exec rust@1.99.0 -- cargo build --locked --release` in `boot/` when `cargo` and `clang` are available, and installs `auth-prompts-fido2` (and, with `--boot`, `auth-prompts-unlock`) into the release. Without a toolchain it **doesn't refuse the whole install**: it installs the rest, sets `reader = "fido2-token"` with a warning, and `remote-unlock` says the helper is missing. No binaries in git. `verify()` gets an ELF launcher kind (checked with `--version`, not `bash -n`) |

## Components

```text
boot/                               Cargo workspace (Rust)
  crates/unlock-core/               pure: state machine, PIN accounting, protocol types/framing. No I/O
  crates/keys/                      FIDO2 via libfido2-sys + our safe wrapper: list, info, retries, probe, secret. Behind a trait
  crates/luks/                      LUKS via libcryptsetup-rs: tokens, open-by-slot. Behind a trait
  crates/plymouth/                  the plymouth client, behind a trait
  bins/auth-prompts-unlock/         the coordinator (initrd) and its --remote relay
  bins/auth-prompts-fido2/          the key helper (initrd and clients)
  rust-toolchain.toml, Cargo.toml (workspace lints), clippy.toml
boot/initcpio/                      mkinitcpio install hooks and the drop-in
  install/auth-prompts-unlock         binaries, units, theme, device drop-ins, config; refuses unless all four hooks present
  install/sd-unlock-net               networkd, dropbear, flush unit (plan's table)
  zz-systemd-initramfs.conf           the guard (three cases; exit 1 on anything unknown)
boot/units/                         auth-prompts-unlock.service, the flush unit, dropbear socket/service, device drop-ins
boot/plymouth/auth-prompts/         the theme (script plugin): card, accent label, key glyph and pulse, field, tries line
bin/remote-unlock, lib/remote_unlock.py   the client (Python)
install.py --boot                   installs the hooks, drop-in, theme, /etc/dropbear-initrd/*, the config; --check verifies
```

The traits exist so the coordinator and the helper run unchanged in **test mode**
(`OMARCHY_AUTH_PROMPTS_TEST=1`, as the rest of the repo) against fakes: a fake key with a scripted
PIN counter, presence and latencies (including "never answers"); a fake LUKS volume with slots; a
fake Plymouth that records prompts and lets tests type, press keys, crash, or leave a stale pid.

## `auth-prompts-fido2` (the key helper)

One device per call; never enumerates-and-tries. JSON in, JSON out; secrets only where stated.

| Subcommand | Input | Output | Touch? |
| --- | --- | --- | --- |
| `list` | — | `[{path, aaguid, fw, pin_retries, uv_retries, client_pin, bio}]` (`pin_retries`/`uv_retries` int **or null**, as `fido2-token -I` prints `undefined` when the CTAP call fails, e.g. `uv retries` on a key without built-in UV; `aaguid` 32 lowercase hex, no dashes, as `~/.ssh/yubikey-aaguids`) (hidraw path from sysfs; AAGUID, options and retries from getInfo/getPinRetries/getUvRetries; `client_pin` true/false/null as `keys.parse_client_pin`; `bio` = `bioEnroll` true; the two keys are told apart by AAGUID, as `yk-has-cred`). One locking open per device, exactly the reads `fido2-token -I` does | no |
| `info --device P` | — | the same object for one device (what `keys.token_info` needs) | no |
| `retries --device P` | — | `{pin_retries}` | no |
| `probe --device P` | stdin: `{rp, credential}` | `{present: bool}` (`up=false` assertion; `FIDO_ERR_NO_CREDENTIALS` → false) | no |
| `secret --device P --pin-fd N` | stdin: `{rp, credential, salt, client_pin_required, up_required, uv_required}`; PIN read once from fd N | stdout: `{passphrase}` = base64 of the 32-byte hmac-secret, systemd's scheme | yes |

Rules, all tested:

- Inputs: `rp` must equal `io.systemd.cryptsetup`; `salt` exactly 32 bytes; credential id 1–1023
  bytes; **any flag field missing → refuse** (systemd would default to "if needed"; we fail closed).
- **Exactly systemd v261's assertion** (`libfido2-util.c`, verified by review): client data hash =
  32 zero bytes; `fido_assert_set_extensions(FIDO_EXT_HMAC_SECRET)` and `set_hmac_salt` before
  `allow_cred`; `up` set (TRUE/FALSE from `up_required`) only when the device's getInfo has the `up`
  option; `uv` set (explicit TRUE/FALSE) only when the device advertises `uv` **and** the token has
  `fido2-uv-required`; the PIN passed iff `fido2-clientPin-required`; the secret from
  `hmac_secret_ptr(a, 0)`, required to be 32 bytes. `probe` = the same assertion without the
  extension and PIN, `up` FALSE (omitted if no `up` option): `FIDO_OK` → present, `NO_CREDENTIALS`
  → absent, **anything else → error**, never "absent". Tests assert these **inputs** (a recording
  fake), since the secret doesn't depend on the client data hash.
- **Timeouts and cancel:** `fido_dev_set_timeout` bounds each CTAP exchange (5 s for list, info,
  retries, probe; 30 s for secret's touch), but not `fido_dev_open`'s `flock` wait (~21 s of
  retries): the **caller's deadline** is the real bound. SIGTERM is blocked except during the wait
  (`fido_dev_set_sigmask`); the handler only sets a flag; the main flow then calls
  `fido_dev_cancel` (CTAPHID_CANCEL, so the key stops waiting for a touch and the next call doesn't
  get CHANNEL_BUSY), closes and exits 6.
- PIN and secret buffers zeroed (`zeroize`); nothing secret on stderr or in logs.
- **Exit codes** (systemd's mapping where it has one): 0 ok; 2 usage; 3 wrong PIN
  (`PIN_INVALID`); 4 **replug needed** (`PIN_AUTH_BLOCKED`, `UV_BLOCKED`): "unplug and replug the
  key"; 7 **PIN blocked** (`PIN_BLOCKED`): "PIN blocked, use the password"; 5 no credential
  (`NO_CREDENTIALS`); 8 token wants more than the slot says (`PIN_REQUIRED`, `UP_REQUIRED`); 6
  timeout or cancelled (`ACTION_TIMEOUT`, our deadline, SIGTERM); 1 anything else.

## `auth-prompts-unlock` (the coordinator)

A single process. Unit: **`Type=oneshot`, `RemainAfterExit=yes`, `TimeoutStartSec=infinity`**
(as systemd's own `systemd-cryptsetup@` units; a `Type=notify` unit would be killed by the initrd's
90 s start timeout while the user is still at the prompt) with a **finite `TimeoutStopSec=10`** (so
a worker ignoring SIGTERM is SIGKILLed and the restart still happens; `TimeoutSec=infinity` would
cover stopping too and could wait forever); **`Restart=on-failure`, `RestartMode=direct`,
`RestartSec=1`, `StartLimitIntervalSec=0`, `KillMode=control-group`**. `RestartMode=direct` matters:
the default mode first fails the pending jobs that depend on the unit (the root device waiting for
the unlock), which would fail the boot even though the service comes back. A crash kills its
workers and starts it again; it never leaves the boot with nobody asking. Tested: a coordinator
crash before the disk opens (the boot continues to a fresh prompt), and a crash with a worker that
ignores SIGTERM (killed after 10 s, restart follows). Status through `sd_notify STATUS=` only.
Ordering and device drop-ins as in the plan's boot-image table. Config `/etc/auth-prompts-unlock.conf` in the image: LUKS UUID, mapping name `root`,
`allow_discards = true`, thresholds (`pin_reserve = 3`, `pin_wrong_limit = 2`, remote idle 120 s).

**Core state machine** (`unlock-core`, pure, every transition unit-tested):

```text
Start ─▶ (reconcile: mapping ours → Done; clear Plymouth) ─▶ Choose ─┬─ key present, retries > reserve, wrong < limit ─▶ KeyPin(dev, slot)
                 └─ otherwise ───────────────────────────────────▶ Password
KeyPin   ── PIN typed ─▶ KeyTouch      ── empty Enter ─▶ Password
KeyTouch ── worker ok ─▶ Done          ── wrong PIN ─▶ Choose (wrong+1 for that dev)
         ── P pressed ─▶ Password      ── timeout/no-cred ─▶ Choose (dev withdrawn)
Password ── ok ─▶ Done                 ── wrong ─▶ Password (tries line)
any      ── remote takes over ─▶ Remote(owner)  (cancel worker, reap, reconcile, clear Plymouth)
Remote   ── ok ─▶ Done   ── disconnect / 120 s idle / 10 min total / local reclaim ─▶ Choose (fresh, single prompt; per-device wrong counters kept)
any      ── Plymouth gone ─▶ Console (password on /dev/console)
Done: mapping verified (is our LUKS UUID, discards on) → exit 0 (oneshot: the unit is then active)
```

- **Workers:** every device and LUKS operation is a child process with a deadline:
  `auth-prompts-fido2`, or `auth-prompts-unlock open-slot` (same binary, a fresh exec with the
  passphrase on a pipe; never `fork()` of a process holding a libcryptsetup context); the coordinator's loop only multiplexes fds, timers,
  `SIGCHLD`, the remote socket and Plymouth. Handover = SIGTERM, wait up to 2 s, SIGKILL, reap, then
  reconcile: if `/dev/mapper/root` exists and is ours, go to Done ("already unlocked" to a remote).
- **Key choice:** keys found via sysfs (`hidraw` with the FIDO usage page, as `60-fido-id.rules`);
  for each, `retries` then `probe` against each enrolled slot's credential, both as bounded
  workers. Two keys present: tried one at a time, each with its own counters.
- **Plymouth:** the only asker. Before any new question after a handover or cancel, the queue is
  cleared by the mechanism the first build test proves (plan: drop the entry; else restart
  `plymouthd` + `show-splash`; else Console). Watched with `--ping` every 2 s and the pid.
- **Which slots:** the key path opens **that one slot** (`activate_by_passphrase(…, Some(slot), …)`);
  the password, console and remote-password paths use **any slot** (`None`), so the recovery key
  typed at the password prompt works. Plymouth and console answers have exactly one trailing `\n`
  stripped, nothing else.
- **Theme:** the hook ships its own `/etc/plymouth/plymouthd.conf` (`Theme=auth-prompts`) into the
  image, after the `plymouth` hook (`add_file` overwrites), so `omarchy-plymouth-set` resetting the
  host's file can't change the boot screen; it depends on Plymouth's `script.so` (present: Omarchy's
  theme uses it), checked by the hook.
- **Console:** `plymouth quit` if half-alive, remove a stale `/run/plymouth/pid`, password prompt on
  `/dev/console` with echo off.
- **Remote socket:** `/run/auth-prompts-unlock.sock`, mode 0600 root, `SO_PEERCRED` checked; one
  owner; a second gets `busy`.
- **Remote limits** (a valid SSH key must not lock the keyboard out): each remote session at most
  10 min in total; while a remote session owns the unlock the screen says so and **P or Escape takes
  it back** (the remote gets `error: reclaimed`); and after 5 `wrong` remote answers in this boot,
  remote unlock is refused for the rest of it (local unlock unaffected).

## The `--remote` relay and the wire protocol

dropbear's forced command runs `auth-prompts-unlock --remote` (no PTY for the key path), which
connects to the socket and relays frames both ways. `--remote --password` (from
`SSH_ORIGINAL_COMMAND`, PTY required, echo off) asks the password and sends it as one frame.

Frames: 4-byte big-endian length, then UTF-8 JSON, max 16 KiB. Two timeouts: **up to 120 s for a
frame to begin** (the client may be asking for the PIN and waiting for a touch; the same as the
remote idle limit), then **30 s to finish a frame once its first byte has arrived**; the 10 min
session cap stays. Tested: a valid answer after 45 s is accepted; a stalled half frame is dropped
after 30 s. Every message has `"v": 1` and `"t"`:

| From | `t` | Fields |
| --- | --- | --- |
| client | `hello` | `mode: "key" \| "password"` |
| tower | `slots` | `[{slot, rp, credential, salt, client_pin_required, up_required, uv_required}]` (public data only) |
| tower | `busy` / `already` | — |
| client (the relay, in password mode) | `answer` | `slot`, `passphrase` (exactly `^[A-Za-z0-9+/]{43}=$`) or `password` |
| tower | `result` | `ok` \| `wrong` \| `error` with a short reason |

The tower accepts at most 3 `answer`s per session and never echoes a secret. The relay and the
client both reject unknown `v`, oversize frames and unknown `t`. `slots` is sent only for `mode:
key`; an `answer`'s `slot` must be one of the FIDO2 slots sent (never slot 0, never a password
slot). Passwords are UTF-8 JSON strings (a non-UTF-8 password can't be used remotely; documented).
`SSH_ORIGINAL_COMMAND`: dropbear sets it empty for `ssh -T`; empty → key mode, exactly
`--password` → password mode, anything else → refused.

## `remote-unlock` (the client, Python)

- `remote-unlock HOST [--password]`, and `remote-unlock --proxy %h %p` for the locked-disk check,
  exactly as in the plan (probe order, "locked" only on 2222, 15 s retry, home vs away, basement
  only through a live ControlMaster or after asking, `ConnectTimeout 0` entries, stdout reserved
  for the banner, `/dev/tty` for everything else, 60 s question timeout, `BatchMode` via
  `gate.resolve()` on the parent ssh).
- **One key on the client** for the whole unlock: `auth-prompts-fido2 list` before and after each
  stage (every FIDO node is listed; an entry with an `error` counts as a key whose identity is
  unknown, so the stage is refused); its own `SSH_ASKPASS` wrapper re-lists at PIN hand-over (still exactly one device, same AAGUID and path, retries >
  3 and unchanged) or returns nothing. Every SSH stage it starts (jump included) gets
  `-o IdentityAgent=none`, so an agent can't sign around the wrapper. Per-key attempt record across all stages; refuses a stage at
  ≤ 3 retries or after 2 wrong PINs.
- **Auth turns:** `remote-unlock` holds a turn **only around its own key steps** (`list`, `probe`,
  `secret` and its PIN card) and **releases it before every child `ssh`**, whose own gate takes the
  turn as today. Holding one across a child ssh would deadlock: `turns.ready()` queues the child's
  entry behind the parent's, and `gate.ancestor_holds_turn()` only exempts an `ssh` ancestor.
- Key path: `ssh -T omarchy-main-unlock` (`hello key`), picks the slot by `probe`, PIN in the
  `ntw.ssh-askpass` card, `secret` with the PIN on a pipe, sends `answer`, prints the result.
- Password path: `ssh -tt` with stdin/stdout/stderr on `/dev/tty` (inside `--proxy`) and the
  original descriptors kept for the relay.

## Changes to the existing Python

What M4 needs, plus the key reads moving onto the helper.

- `lib/names.py`: `auth-prompts-fido2` is a libfido2 program (it takes the device lock like
  `ssh-sk-helper`), so its kernel `comm`, truncated to 15 characters (`auth-prompts-fi`), joins
  `LIBFIDO2` and `FRIENDLY` ("security-key reader": on the desktop its main job is the ssh/polkit key read, not disk unlock). Otherwise the C2 key-busy detection would show it as
  "auth-prompts-fi (pid N)" and could cancel a waiting polkit card against it.
- `lib/gate.py`: no change in behaviour; `remote_unlock.py` imports `resolve()` and
  `control_master_alive()`.
- `lib/turns.py`: a new kind `unlock` (accepted by `_valid_v1`, which today allows only `ssh` and
  `pkexec`; named by `places()`/`auth-turn list`), held only around `remote-unlock`'s own key steps.
- `lib/keyuse.py`: `ours()` also roots on `unlock` entries' pids, so `remote-unlock`'s
  `auth-prompts-fido2` children count as ours, not as an outside program holding the key.
- `tests/conftest.py`: `OMARCHY_AUTH_PROMPTS_FIDO2` joins `TEST_VARS`.
- **Key reads move to the helper** (in this project): `keys.token_info()` and its parsers
  (`parse_pin_retries`, `parse_uv_retries`, `parse_bio`, `parse_client_pin`, `parse_aaguid`) become
  one `keys.read_info(device) -> Info | None` over `auth-prompts-fido2 info --device P` (JSON, its
  own timeout, the same single locking read). Callers (`single_device_reading`, `yk_has_cred.py`,
  `watchdog.py`, `polkit_session.py`, `gate.py`) use `Info` fields instead of parsed text; the
  `Reading` record and `pin-retries.json` are unchanged. `settings.py` gets the tool
  `auth-prompts-fido2` (`OMARCHY_AUTH_PROMPTS_FIDO2`, test-mode fake as for `fido2-token`).
- **Rollback switch:** `shell.toml` `[keys] reader = "helper" | "fido2-token"`, default **`fido2-token`**; a machine flips to `helper` only after `tools/compare-key-readers` matched there (review, 2026-10-10).
  The `fido2-token` parsers stay, tested, behind it, so one setting puts the `pkexec`/`sudo`/SSH
  path back on Yubico's tool without a reinstall. Removed only after the helper has run on all
  three machines for a while (a later commit, its own decision).
- **Equivalence before the switch:** in `make test`, each canned `fido2-token -I` output and a
  fake helper's JSON for the same key give the same `Info` (including `undefined` → `None`, and a
  null `pin_retries` making `single_device_reading()` return `None` as today). On **real keys** it
  can't run in test mode (`keys.devices()` is empty there by design), so it's a manual tool,
  `tools/compare-key-readers`, run by the user with one key plugged in and nothing pending (like
  `install.py`'s `compare_yk_has_cred`), on each machine before its `reader` default flips.

## Testing

- **Rust unit tests** (`cargo test`): the state machine (every edge above, plus races as event
  orderings: worker success arriving after a takeover, two remote connects, disconnect in every
  state), PIN accounting, frame codec (fuzz-style round trips and rejects), flag mapping against a
  table taken from systemd's source.
- **Integration in test mode** (pytest driving the real binaries): the coordinator against fake
  key/LUKS/Plymouth: Enter-for-password, P during touch, a retry read that never returns, Plymouth
  crash with stale pid, `plymouth.enable=0`, abandoned-prompt clearing, takeover during half-typed
  input then disconnect (exactly one prompt; first answer reaches the coordinator), late device.
  `remote-unlock` against a fake dropbear (a local socket pair) and fake helper: the proxy paths,
  BatchMode, ConnectTimeout, `p` via plain ssh, key swap at PIN hand-over, fake counters.
- **Guard tests:** the drop-in against today's hooks, a converted set, systemd-only without ours,
  `encrypt` missing, unknown hooks: convert / unchanged / exit 1.
- **Real hardware** (the plan's steps 3 and 9, not in `make test`): the scratch-LUKS proof on the
  laptop first (`systemd-cryptenroll` a PIN slot, open only with `auth-prompts-fido2 secret`), then
  the laptop rehearsal, then the tower.

## Build order

1. `unlock-core` (types, state machine, protocol) with its tests.
2. `keys` + `auth-prompts-fido2`, fake first; then the **scratch-LUKS proof on the laptop**: if the
   secret doesn't open the slot, stop and fix before anything else.
3. `luks`, `plymouth`, the coordinator; test-mode integration.
4. Plymouth theme; preview in a window (plan step 2), and the **Plymouth queue/keystroke test**
   that fixes the clearing mechanism.
5. initcpio hooks, units, guard; scratch image builds (plan step 4).
6. `remote-unlock` and its proxy; fake-dropbear tests.
7. `install.py --boot` / `--check`; `machines/*.md`.
8. The key-read move (`keys.read_info`, rollback switch, equivalence test), installed on omarchy-main,
   then the laptop and the basement, each with `pkexec true`, `sudo true` and `yk-ssh` checked after.

Each step: `make gate` and `make test` green, `rust-reviewer` (writing-rust) on the Rust, commit.

## Open questions (settled during the build)

- Whether the `up=false` probe succeeds on these YubiKeys' firmware for systemd's non-resident
  credentials (systemd relies on it; checked in the laptop proof).
- The Plymouth queue-clearing mechanism (above).
