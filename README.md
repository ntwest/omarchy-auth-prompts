---
kind: process
status: active
last_verified: 2026-12-05
---

# omarchy-auth-prompts

Current delivery status and remaining work are in the [roadmap](plans/README.md) and the
[current state](docs/context/current-state.md). The [architecture](docs/architecture.md) covers
local turns, the shared card and planned boot unlock.

Authentication prompts for main, Legion, basement and Asus: the shared polkit and SSH cards and
hardware-key turns. Remote root approval and seat SSH logins belong to the sibling
`remote-approval` repository. The two towers have
shared this source since 2026-10-05; it now supplies both laptops as well. Each machine's config
repo records its installed state and points here.

| Machine | Role | Notes |
| --- | --- | --- |
| `omarchy-main` | Main desktop, approval seat and target | Private `machine-configuration-omarchy-main` repo (`yubikey/omarchy-main.md`) |
| `omarchy-legion-laptop` | Approval seat and target | Private `machine-configuration-omarchy-legion-laptop` repo (`yubikey/omarchy-legion-laptop.md`) |
| `omarchy-basement` | Basement server and command target | Private `machine-configuration-omarchy-basement` repo (`yubikey/omarchy-basement.md`) |
| `omarchy-asus-l203m` | Approval seat and target | Private `machine-configuration-omarchy-asus-l203m` repo (`yubikey/omarchy-asus-l203m.md`) |

On November 29 all four machines completed the broker cutover, and on December 1 the broker,
seat signer and patched OpenSSH were removed from this repository. The
[retirement plan](docs/plans/2026-11-29-legacy-privilege-retirement.md) records the routes and the
checks that remain. Their old architecture is in `docs/_archive/retired-privilege-20261201/`.

## What is here

Proposed work: [screen unlock and USB/YubiKey boot unlock](docs/plans/2026-10-25-screen-and-boot-unlock.md), drafted 2026-10-25 and reviewed 2026-11-25. The proposal is plan-only. It does not authorize an auth rollout.

| Path | What |
| --- | --- |
| `polkit-dialog/` | `ntw.polkit`, a clone of Omarchy's `omarchy.polkit` shell plugin: YubiKey touch/PIN states, orphan and contention detection, optional reversed label. Plus the helpers it ships with (`security-key-status.py`, `fido_locks.py`, `pam-u2f-trace.py`) and the September diagnostics `fido-wait-free` and `fido-contention-watch`, which no machine runs since 2026-12-05 |
| `ssh-askpass/` | `ntw.ssh-askpass` shell plugin and `omarchy-ssh-askpass`: password, passphrase and security-key prompts for ssh in a polkit-style dialog. |
| `plans/` | The [roadmap](plans/README.md) and open design notes and investigations (device contention, key-only failures, LUKS, upstream reports, ...). Built behavior is in [docs/architecture/](docs/architecture.md) |
| `skills/security-keys/` | The agent skill: rules for working near a pending authentication |
| [`install-yubikey-auth.sh`](install-yubikey-auth.sh) | pam_u2f setup for polkit and sudo |
| [`install.py`](install.py) | Release install for this user: `make install ARGS="--auth-card /mnt/work/projects/auth-cards/plugin/AuthCard.qml"` / `make uninstall`. The card comes only from the auth-cards repository (no copy here); later installs carry it forward from the active release. A host with no auth-cards checkout (basement, the laptops) first needs `plugin/AuthCard.qml` copied over from main's checkout; pass that copy with `--auth-card`. Nothing installed points into the repo; `uninstall` restores what it replaced |
| `authprompts/` | The user-side Python package, one subpackage per sprawl charter: `base` (settings, procs, events), `turns` (the turn list, notices, key scanning), `ssh` (the gate, the watchdog, the Python askpass), `polkit` (the companion process, key recovery, machine checks), `cli` (`auth-turn`) and `install` (what `install.py` calls). Each may import only the ones below it, which `agent-practice-sprawl.toml` (`may_import`) checks |
| `lib/` | The four flat modules the root half installs under `/usr/local/lib/omarchy-auth-prompts/lib/` (with `polkit-dialog/fido_locks.py`): `pam_waiter.py`, `pam_edit.py`, `system_apply.py` and `auth_apply.py`. They import only each other, so the emergency `system_apply.py uninstall` works from the installed folder alone, and a user release changes none of the eight installed root files |
| `ssh/` | `omarchy-auth-prompts.conf.in`, the `Match exec` block installed as `~/.ssh/omarchy-auth-prompts.conf` |
| `bin/` | Entry points: `auth-turn`, `omarchy-ssh-askpass` and `pkexec-queued` (`pkexec` through the turn list; works around Quickshell 0.3.1 dropping overlapping polkit requests). Tests: `tests/test-pkexec-queued.sh` |
| `tools/` | `contact_sheet.py`: every dialog state rendered on a plain backdrop (see below) |
| `handoffs/` | Tasks for other agents, e.g. the local Quickshell patch (nothing sent upstream) |

History before 2026-10-05 is the old tower's `yubikey/` and `skills/security-keys/`, carried over
from `ntwest/machine-configuration-omarchy-tower` with `git filter-repo`.

## Python and the gate

Runtime code uses the system `/usr/bin/python3` and the standard library only (Arch's rolling
`python`, 3.14 now; `requires-python = ">=3.14"` is a minimum). The dialogs call their helpers by
that absolute path, not through `PATH`, where mise's Python comes first.

```bash
just ci     # formatting, lint, types, strict docs, advisory sprawl and all test suites
just test   # pytest and all three JS suites and shell tests; forwards options to pytest
```

Temporary files default to `/mnt/scratch` when running `just test` or `just build`.
Set `BUILD_SCRATCH_ROOT` in the Git-ignored `.env.just` to choose another scratch directory.
`just clean` uses the same root and removes completed runs marked by this project.

In the gate: `authprompts/`, `lib/`, `install.py`, the `bin/*` entry points (`auth-turn`, `omarchy-ssh-askpass`,
`auth-turn-pam`, `auth-prompts-apply`, `auth-prompts-pin-off`), `tools/`, `polkit-dialog/fido_locks.py`, `security-key-status.py`,
`pam-u2f-trace.py`, `tests/`.
Left out on purpose: `fido-wait-free.py` (replaced by the PAM turn waiter `auth-turn-pam`; basement's
copy was removed on 2026-12-05), `fido-contention-watch.py` (root service, not ported),
`research/` and `live-test/` (one-off tools). The pytest suite runs the helpers against a fake
`/sys`, `/dev` and `/proc` tree (`tests/conftest.py`); nothing opens a security key.

## SSH between the machines

`ntw` logs in between the four machines with touch-only `ssh:ntw-touch` credentials on all three
keys. The main machine-configuration repository owns the public SSH snapshots and restore workflow;
see its [SSH runbook](https://github.com/ntwest/machine-configuration-omarchy-main/blob/master/ssh/README.md).
The numbered key handles were retired on 2026-12-01; keys are now named, such as `ntw-nfc-a`.

`desktop-ssh laptop`, `desktop-ssh main` and `desktop-ssh basement` use ordinary SSH aliases with
the desktop prompt environment. That wrapper and its installer are maintained in the main
configuration repo's `ssh/` directory.

### Which key ssh offers

Seat SSH logins offer named public key files such as `~/.ssh/id_ed25519_sk_touch_ntw-nfc-a.pub`
through the `remote-approval` key service, which signs with whichever listed YubiKey is plugged in.
The `yk-has-cred` helper that probed the key and `~/.ssh/yubikey-aaguids` are retired: no SSH
config calls it since 2026-12-01, and releases no longer ship it.

## Retired: seat-signing sessions and the privilege broker

Releases built from 2026-12-01 no longer ship the privilege broker, its `ssh` wrapper, the
reusable seat-signing sessions (`ssh-seat-session`, `ssh-seat-job`, `ssh-seat-remote`),
`yk-has-cred` or `yk-ssh`. Remote approval and seat SSH logins belong to `remote-approval`.
Activating a newer release removes those launchers and the `ntw.privilege-seat` plugin, keeps any
you edited by hand, and puts back a file a release had replaced. A rollback to a release with the
seat-signing launchers is refused. Their source, tests and labs were removed in commit `9955e36`.
The plan is
[docs/plans/2026-11-29-legacy-privilege-retirement.md](docs/plans/2026-11-29-legacy-privilege-retirement.md).

## One turn for every prompt

Two prompts must never be live at once: a PIN typed into the wrong one costs a YubiKey PIN retry
(3 in a row block the key until replugged, 8 permanently) or an account password attempt, a touch
can approve the wrong request, and concurrent access wedges the FIDO applet for ~30 s.

- **The turn list** is a queue in `$XDG_RUNTIME_DIR/auth-turn/`; `auth-turn list` shows it. One
  entry is active; the others wait.

  For local routing, `pkexec-queued` takes a turn for a polkit request and holds it while the dialog
  is open. A waiting caller prints `waiting for another authentication to finish: <what>`.

  A request approved from another machine goes through remote-approval's `approve-pam`, the first
  auth line in `/etc/pam.d/polkit-1`; it steps aside when no seat is chosen and this local turn runs.
- **ssh logins queue too.** `install.py install --ssh-config` adds one line to
  `~/.ssh/config`: `Include ~/.ssh/omarchy-auth-prompts.conf`. It goes at the top, or right after
  remote-approval's managed block when there is one, because that block's `Tag no-auth-turn` only
  reaches the gate if ssh reads it first (`install.py status` reports an Include left above it). That file holds a `Match ... exec`
  block that never matches; ssh runs `auth-turn ssh-gate` while it reads its config, before any key
  is touched. The gate registers a turn, waits for it (up to 2 min, then the login is stopped with
  a notification) and starts a watchdog that releases the turn once the login is done. A login
  that uses an existing ControlMaster socket takes no turn. Each gated ssh pays ~0.25 s for
  `ssh -G` (the label); a multiplexed `ssh old-tower true` takes ~0.2 s in all. The gate always
  exits 1, so a broken gate leaves ssh as it was.
- **Include position.** An earlier `Host` block wins over later ones, so keep the `Include` below
  any block whose `User` or `HostName` the gate must see (the old tower's `old-tower-root` block:
  the card shows the red root warning only if the gate sees `root@`). A reinstall puts the line
  back at the top; move it down again.
- **Opting out.** `Tag no-auth-turn` in a `Host` block above the `Include`, or `ssh -P no-auth-turn`
  for one call.
- **VPN and enterprise logins.** The route to the host (tailnet, VPN, jump host) is ssh's business;
  the gate only sees the host and the key. Tailscale SSH, Teleport, AWS SSM and Cloudflare Access
  logins are only as strong as their own sign-in and do not use the key, so they take no turn;
  logins that use a security-key certificate still queue.
- **The askpass** (`omarchy-ssh-askpass`, `authprompts/ssh/askpass.py`) only displays: the turn is the gate's.
  It takes the label, root warning and PIN tries from the turn entry, and says "unverified host"
  when there is none. See [`ssh-askpass/README.md`](ssh-askpass/README.md).
- **Session `SSH_ASKPASS`.** `--session-env` writes `~/.config/uwsm/env.d/50-omarchy-auth-prompts`
  (`export SSH_ASKPASS=~/.local/bin/omarchy-ssh-askpass`), taking effect at the next login, so ssh
  started without a terminal asks in the dialog.
- **Testing a fresh login.** Stop the master with `ssh -O exit <host>` first, or use
  `-o ControlMaster=no -o ControlPath=none` for a one-off login that ignores it.
- **Typing into the PIN card.** It wants the YubiKey PIN, not the account password: a wrong one
  costs a PIN try (three in a row need a replug). ssh asks once per key per login, and a wrong PIN
  fails the login. The card shows the tries left.
- **C2 is implemented:** wrong-PIN reporting, polkit coordination and the root PAM waiter are
  source features. Installed state varies by machine; see the [roadmap](plans/README.md) and
  machine records rather than this earlier C1 description.
- **Requests cancelled while the screen is locked** (deliberate: a touch at the lock screen would
  approve an unseen request) should be impossible to miss afterwards.
- **Polkit vs polkit is NOT serial in Quickshell 0.3.1.** It activates a second request at once,
  replacing the live one, and deleting it when the first finishes: its `pkexec` hangs (the "lost
  request"). `pkexec-queued` covers our own callers. See
  `docs/architecture/local-authentication.md`.

### Install, test mode, uninstall

```bash
make install ARGS="--ssh-config --session-env --auth-card /mnt/work/projects/auth-cards/plugin/AuthCard.qml"   # = /usr/bin/python3 -I install.py install ...
/usr/bin/python3 -I install.py status      # drift check
make uninstall               # puts back the symlinks, scripts and plugin copies it replaced
```

`install` needs a clean tree (`--allow-dirty` overrides), builds a release under
`~/.local/share/omarchy-auth-prompts/`, backs up what it replaces, and restarts the shell only
when no prompt is live. Rolling back to a release older than the `omarchy-auth-prompts` launcher removes that
launcher; use the checkout then.

Tests run in test mode (`OMARCHY_AUTH_PROMPTS_TEST=1` plus a runtime override): temporary
directories, a fake `pkexec`, no notifier, no shell. `just test` sets it. Outside test mode the
variables change nothing.

### Previewing the dialogs

Both plugins have preview hooks that draw a card from a described state, with no reply, no input
and no real request: `omarchy-shell shell summon ntw.ssh-askpass '{"preview": true, ...}'` and
`omarchy-shell ntw.polkit preview '<json>'`. `tools/contact_sheet.py [OUT_DIR]` runs every state
through them and assembles a labelled sheet (needs `grim` and ImageMagick; it refuses while a real
prompt may be live, and the cards flash on the focused monitor).

## Rules

Read [`skills/security-keys/SKILL.md`](skills/security-keys/SKILL.md) before running any
libfido2 tool, editing `/etc/pam.d/*`, or restarting the shell while a `pkexec` may be waiting.

### Key detected, authentication falls back silently

After two requests fall back to a password without a key touch/PIN prompt on
the same plugged-in FIDO device, the polkit companion posts **Security key
authentication failed** once the request has ended. The notice suggests a
replug; it does not claim the applet is stuck. A touch/PIN prompt clears the
count, a replug starts a new count, and notices are limited to one every five
minutes. Discovery reads sysfs only, without opening or probing the key.

On omarchy-main's tested VIA hub (`2109:2811`, USB3 peer `2109:8110`), port 4,
clicking the notice runs a **manual** USB-port reset. It queues a graphical
authentication, then checks that the original key is still plugged in, the
companion USB3 port is empty, and no helper or program is using a FIDO device.
Only the paired port-4 controls are cycled for two seconds; both are restored
if cycling fails. Changed devices or unsupported ports are refused. Other
machines get the replug advice without a reset action. Physical voltage cutoff
and recovery of an actively stuck applet remain unverified.

The local gate is `just ci`. Run `just setup` first in a new checkout. Ruff and basedpyright
use `uv.lock`; ShellCheck 0.11.0, shfmt 3.14.1 and Taplo 0.10.0 use `mise.toml`. The gate
uses ESLint 9.39.1, markdownlint-cli2 0.20.0 and yamllint 1.37.1 at exact versions. QML lint
requires Qt 6.8 or later and Quickshell type metadata; this branch was checked with Qt 6.12.0.
The QML interface stubs cover host settings and the separately packaged AuthCard.

`just test` runs every suite even when one fails. Options go to pytest, for example
`just test -k "install or rollback"`. Sprawl stays advisory in observe mode; pending edges
still need the owner. Both sprawl recipes use `--no-update`.

Build and test temporary files default to `/mnt/scratch`. An ignored `.env.just` can set
`BUILD_SCRATCH_ROOT`. `just install-worktree-hook` registers a post-checkout command to copy
that file into new worktrees. `just clean` removes only this project’s marked, unlocked
scratch runs. Make gate and test targets delegate to Just.
