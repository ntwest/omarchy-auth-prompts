# M4: unlock the disk at boot with a key, the password, or from another machine

Design v1, 2026-10-09, branch `m4-boot-unlock`. Implements the machine plan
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
|---|---|
| Language, boot side | **Rust** (user's choice, 2026-10-09). The boot image has no Python; these parts talk to libfido2 and libcryptsetup directly |
| Language, client side | `remote-unlock` stays **stdlib Python** (repo rule, `/usr/bin/python3`), reusing `gate.py` (`ssh -G`), the turn waiter and `ntw.ssh-askpass`. It never does key work itself: every key operation goes through the Rust `auth-prompts-fido2` |
| Existing Python | Stays Python (Python is on every host anyway; only the boot image lacks it). Its key reads move onto `auth-prompts-fido2` **in this project** (user, 2026-10-09), so one tool reads keys everywhere |
| FIDO2 library | **`fido2-rs` 0.6.0** over the system **libfido2 1.17.0**: the same library systemd's own FIDO2 code uses, so hmac-secret, PIN/uv handling and errors match systemd exactly; takes libfido2's exclusive device `flock` (see `plans/device-contention.md`); `fido_dev_set_timeout` and `fido_dev_cancel` give bounded, cancellable operations. A pure-Rust CTAP crate was rejected: a second implementation of the very thing that must match systemd bit for bit |
| LUKS library | **`libcryptsetup-rs` 0.16.1** over the system cryptsetup 2.8.7: read token JSON, open by keyslot with a passphrase held in memory, `CRYPT_ACTIVATE_ALLOW_DISCARDS`. Fallback if the crate gets in the way: the `cryptsetup` binary with the passphrase on a pipe, no newline |
| Plymouth | Driven through the `plymouth` client (`ask-for-password`, `display-message`, `watch-keystroke`, `--ping`, `quit`), one question outstanding at a time, owned by the coordinator. No libplymouth binding |
| Crate layout | One Cargo workspace `boot/` with a pure core and thin I/O: see Components |
| Lints and gate | `writing-rust` conventions: its `strict-lints.toml` table in the workspace `Cargo.toml`; `make gate` adds `cargo fmt --check` and `cargo clippy --workspace --all-targets --all-features -- -D warnings`; `make test` adds `cargo test --workspace`. `rust-version` set to the toolchain in use (1.99) and checked |
| Toolchain | `rust 1.99.0` through mise, pinned by `boot/rust-toolchain.toml`; `Cargo.lock` committed, dependencies fetched once and built `--locked` (the gate then needs no network). Built on omarchy-main; the laptop and the basement install the built `auth-prompts-fido2` from the release (same Arch, same libfido2) |

## Components

```
boot/                               Cargo workspace (Rust)
  crates/unlock-core/               pure: state machine, PIN accounting, protocol types/framing. No I/O
  crates/keys/                      FIDO2 via fido2-rs: list, probe, retries, secret. Behind a trait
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
|---|---|---|---|
| `list` | — | `[{path, aaguid, fw, pin_retries, uv_retries, client_pin, bio}]` (hidraw path from sysfs; AAGUID, options and retries from getInfo/getPinRetries/getUvRetries; `client_pin` true/false/null as `keys.parse_client_pin`; `bio` = `bioEnroll` true; the two keys are told apart by AAGUID, as `yk-has-cred`). One locking open per device, exactly the reads `fido2-token -I` does | no |
| `info --device P` | — | the same object for one device (what `keys.token_info` needs) | no |
| `retries --device P` | — | `{pin_retries}` | no |
| `probe --device P` | stdin: `{rp, credential}` | `{present: bool}` (`up=false` assertion; `FIDO_ERR_NO_CREDENTIALS` → false) | no |
| `secret --device P --pin-fd N` | stdin: `{rp, credential, salt, client_pin_required, up_required, uv_required}`; PIN read once from fd N | stdout: `{passphrase}` = base64 of the 32-byte hmac-secret, systemd's scheme | yes |

Rules, all tested: `rp` must equal `io.systemd.cryptsetup`; `salt` exactly 32 bytes; credential id
1–1023 bytes; flags map exactly as systemd's `libfido2-util.c` (PIN sent → pinUvAuthParam; the `uv`
option only if `uv_required`; `up` from `up_required`); `--timeout-ms` (default 5000 for list,
retries, probe; 30000 for secret) via `fido_dev_set_timeout`, and SIGTERM → `fido_dev_cancel`
then exit; the PIN and secret buffers are zeroed (`zeroize`) after use; nothing secret goes to
stderr or logs. Exit codes: 0 ok, 3 wrong PIN, 4 PIN blocked/needs replug, 5 no credential, 6
timeout/cancelled, 2 usage, 1 other.

## `auth-prompts-unlock` (the coordinator)

A single process, `Type=notify`, unit ordering and device drop-ins as in the plan's boot-image
table. Config `/etc/auth-prompts-unlock.conf` in the image: LUKS UUID, mapping name `root`,
`allow_discards = true`, thresholds (`pin_reserve = 3`, `pin_wrong_limit = 2`, remote idle 120 s).

**Core state machine** (`unlock-core`, pure, every transition unit-tested):

```
Start ─▶ Choose ─┬─ key present, retries > reserve, wrong < limit ─▶ KeyPin(dev, slot)
                 └─ otherwise ───────────────────────────────────▶ Password
KeyPin   ── PIN typed ─▶ KeyTouch      ── empty Enter ─▶ Password
KeyTouch ── worker ok ─▶ Done          ── wrong PIN ─▶ Choose (wrong+1 for that dev)
         ── P pressed ─▶ Password      ── timeout/no-cred ─▶ Choose (dev withdrawn)
Password ── ok ─▶ Done                 ── wrong ─▶ Password (tries line)
any      ── remote takes over ─▶ Remote(owner)  (cancel worker, reap, reconcile, clear Plymouth)
Remote   ── ok ─▶ Done   ── disconnect / 120 s idle ─▶ Choose (fresh, single prompt)
any      ── Plymouth gone ─▶ Console (password on /dev/console)
Done: mapping verified (is our LUKS UUID, discards on) → sd_notify READY → exit 0
```

- **Workers:** every device and LUKS operation is a child process (`auth-prompts-fido2` or a
  forked LUKS opener) with a deadline; the coordinator's loop only multiplexes fds, timers,
  `SIGCHLD`, the remote socket and Plymouth. Handover = SIGTERM, wait up to 2 s, SIGKILL, reap, then
  reconcile: if `/dev/mapper/root` exists and is ours, go to Done ("already unlocked" to a remote).
- **Key choice:** keys found via sysfs (`hidraw` with the FIDO usage page, as `60-fido-id.rules`);
  for each, `retries` then `probe` against each enrolled slot's credential, both as bounded
  workers. Two keys present: tried one at a time, each with its own counters.
- **Plymouth:** the only asker. Before any new question after a handover or cancel, the queue is
  cleared by the mechanism the first build test proves (plan: drop the entry; else restart
  `plymouthd` + `show-splash`; else Console). Watched with `--ping` every 2 s and the pid.
- **Console:** `plymouth quit` if half-alive, remove a stale `/run/plymouth/pid`, password prompt on
  `/dev/console` with echo off.
- **Remote socket:** `/run/auth-prompts-unlock.sock`, mode 0600 root, `SO_PEERCRED` checked; one
  owner; a second gets `busy`.

## The `--remote` relay and the wire protocol

dropbear's forced command runs `auth-prompts-unlock --remote` (no PTY for the key path), which
connects to the socket and relays frames both ways. `--remote --password` (from
`SSH_ORIGINAL_COMMAND`, PTY required, echo off) asks the password and sends it as one frame.

Frames: 4-byte big-endian length, then UTF-8 JSON, max 16 KiB, read with a 30 s per-frame
timeout. Every message has `"v": 1` and `"t"`:

| From | `t` | Fields |
|---|---|---|
| client | `hello` | `mode: "key" \| "password"` |
| tower | `slots` | `[{slot, rp, credential, salt, client_pin_required, up_required, uv_required}]` (public data only) |
| tower | `busy` / `already` | — |
| client (the relay, in password mode) | `answer` | `slot`, `passphrase` (exactly `^[A-Za-z0-9+/]{43}=$`) or `password` |
| tower | `result` | `ok` \| `wrong` \| `error` with a short reason |

The tower accepts at most 3 `answer`s per session and never echoes a secret. The relay and the
client both reject unknown `v`, oversize frames and unknown `t`.

## `remote-unlock` (the client, Python)

- `remote-unlock HOST [--password]`, and `remote-unlock --proxy %h %p` for the locked-disk check,
  exactly as in the plan (probe order, "locked" only on 2222, 15 s retry, home vs away, basement
  only through a live ControlMaster or after asking, `ConnectTimeout 0` entries, stdout reserved
  for the banner, `/dev/tty` for everything else, 60 s question timeout, `BatchMode` via
  `gate.resolve()` on the parent ssh).
- **One key on the client** for the whole unlock: `auth-prompts-fido2 list` before and after each
  stage; its own `SSH_ASKPASS` wrapper re-lists at PIN hand-over (same AAGUID and path, retries >
  3 and unchanged) or returns nothing. Per-key attempt record across all stages; refuses a stage at
  ≤ 3 retries or after 2 wrong PINs.
- Takes its own auth turn around PIN and touch steps (`turns.py`).
- Key path: `ssh -T omarchy-main-unlock` (`hello key`), picks the slot by `probe`, PIN in the
  `ntw.ssh-askpass` card, `secret` with the PIN on a pipe, sends `answer`, prints the result.
- Password path: `ssh -tt` with stdin/stdout/stderr on `/dev/tty` (inside `--proxy`) and the
  original descriptors kept for the relay.

## Changes to the existing Python

Only what M4 needs; the existing key reads stay as they are.

- `lib/names.py`: `auth-prompts-fido2` is a libfido2 program (it takes the device lock like
  `ssh-sk-helper`), so its kernel `comm`, truncated to 15 characters (`auth-prompts-fi`), joins
  `LIBFIDO2` and `FRIENDLY` ("disk unlock"). Otherwise the C2 key-busy detection would show it as
  "auth-prompts-fi (pid N)" and could cancel a waiting polkit card against it.
- `lib/gate.py`: no change in behaviour; `remote_unlock.py` imports `resolve()` and
  `control_master_alive()`.
- `lib/turns.py`: `remote-unlock` is a turn holder like an SSH login (its own kind, so `auth-turn
  list` names it).
- **Key reads move to the helper** (in this project): `keys.token_info()` and its parsers
  (`parse_pin_retries`, `parse_uv_retries`, `parse_bio`, `parse_client_pin`, `parse_aaguid`) become
  one `keys.read_info(device) -> Info | None` over `auth-prompts-fido2 info --device P` (JSON, its
  own timeout, the same single locking read). Callers (`single_device_reading`, `yk_has_cred.py`,
  `watchdog.py`, `polkit_session.py`, `gate.py`) use `Info` fields instead of parsed text; the
  `Reading` record and `pin-retries.json` are unchanged. `settings.py` gets the tool
  `auth-prompts-fido2` (`OMARCHY_AUTH_PROMPTS_FIDO2`, test-mode fake as for `fido2-token`).
- **Rollback switch:** `shell.toml` `[keys] reader = "helper" | "fido2-token"` (default `helper`).
  The `fido2-token` parsers stay, tested, behind it, so one setting puts the `pkexec`/`sudo`/SSH
  path back on Yubico's tool without a reinstall. Removed only after the helper has run on all
  three machines for a while (a later commit, its own decision).
- **Equivalence test before the switch:** for each canned `fido2-token -I` output in the tests and
  each real key (read-only, one key plugged in, nothing pending), the helper's `info` and the
  parsed `fido2-token` text give the same `Info`. `install.py install` refuses `reader = "helper"`
  when the helper binary is missing or fails `--version`; `--check` reports it.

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

- Does `fido2-rs` 0.6.0 expose hmac-secret extension input/output and `fido_dev_get_retry_count`,
  `fido_dev_cancel`, `fido_dev_set_timeout`? If not, those calls go through `libfido2-sys` 0.5.1
  directly, in one `unsafe` module with SAFETY comments.
- The Plymouth queue-clearing mechanism (above).
- Does `libcryptsetup-rs` 0.16.1 build against cryptsetup 2.8.7 and expose token JSON reads? Else
  the `cryptsetup` binary (`token export`, `open --key-file - --key-slot`).
- Image size added by the Rust binaries (expected a few MB; check against the ESP's free space).
