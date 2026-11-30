---
kind: process
status: active
last_verified: 2026-11-16
---

# omarchy-auth-prompts

Current delivery status and remaining work are in the [roadmap](plans/README.md). The
[architecture](docs/architecture.md) covers local turns, delegated SSH signing, remote privilege
approval and planned boot unlock. This coordinator carries the remote-privilege integration;
consult those documents before preparing a release.

Authentication prompts and root approval for main, Legion, basement and Asus: the shared polkit
and SSH cards, hardware-key turns, and command-specific remote approval. The two towers have
shared this source since 2026-10-05; it now supplies both laptops as well. Each machine's config
repo records its installed state and points here.

| Machine | Role | Notes |
|---|---|---|
| `omarchy-main` | Main desktop, approval seat and target | [`machines/omarchy-main.md`](machines/omarchy-main.md) |
| `omarchy-legion-laptop` | Approval seat and target | [`machines/omarchy-legion-laptop.md`](machines/omarchy-legion-laptop.md) |
| `omarchy-basement` | Basement server (Jellyfin, Immich) and command target | [`machines/office-tower-omarchy.md`](machines/office-tower-omarchy.md) |
| `omarchy-asus-l203m` | Approval seat and target | [`machines/omarchy-asus-l203m.md`](machines/omarchy-asus-l203m.md) |

On November 29 all four machines completed the broker cutover. The
[retirement plan](docs/plans/2026-11-29-legacy-privilege-retirement.md) records the verified
approval routes and the checks that precede removal of the old code from this repository.

## Legacy SSH connection commands

Use `privilege-connection` to keep one checked SSH login open as the ordinary user `ntw`. Authenticate SSH once, then approve each remote privileged command separately.

```sh
privilege-connection connect --on laptop --key 0407 --ttl 1h
privilege-connection status --on laptop --key 0407
privilege-connection status --on laptop --key 0407 --json
privilege-connection disconnect --on laptop --key 0407
```

The default connection lifetime is one hour; the maximum is 24 hours. Calling Connect again reports the existing expiry without renewing it. Status may check the existing SSH control socket but never starts authentication. Disconnect closes only the checked connection and does not undo a committed command.

Main has approved root `id -u` requests on Legion and basement through the normal installed CLI with physical key 0407.

Installed releases and which routes have passed are in the [deployment architecture](docs/architecture/remote-privilege-deployment.md).

Ordinary enrolled SSH sessions support per-command approval.

Main-to-Legion `pkexec-queued /usr/bin/true` returned exit zero without manual route opening.

The [0408 enrollment record](docs/proof/2026-11-14-yubikey-0408-enrollment.md) records the new key's results.

The wider physical matrix remains open.

Read the [protocol and operating commands](docs/architecture/remote-privilege.md), [shared UI](docs/architecture/authentication-ui.md), and [installed versions and acceptance](docs/architecture/remote-privilege-deployment.md). The [roadmap](plans/README.md) puts ordinary-SSH acceptance first, then missing live cases, diagnostics and recovery acceptance. Upgrader/reinstall tooling is not a prerequisite.

## What is here

Proposed work: [screen unlock and USB/YubiKey boot unlock](docs/plans/2026-10-25-screen-and-boot-unlock.md), drafted 2026-10-25 and reviewed 2026-11-25. The proposal is plan-only. It does not authorize an auth rollout.

| Path | What |
|---|---|
| `polkit-dialog/` | `ntw.polkit`, a clone of Omarchy's `omarchy.polkit` shell plugin: YubiKey touch/PIN states, orphan and contention detection, optional reversed label. Plus the helpers it ships with (`security-key-status.py`, `fido_locks.py`, `pam-u2f-trace.py`) and the root-side guards (`fido-wait-free`, `fido-contention-watch`) |
| `ssh-askpass/` | `ntw.ssh-askpass` shell plugin, `omarchy-ssh-askpass` and `yk-ssh`: YubiKey PIN and touch prompts for ssh in a polkit-style dialog, so a session without a terminal can open a YubiKey login |
| `plans/` | Design notes and investigations (device contention, the dialog, remote SSH auth, LUKS, ...) |
| `skills/security-keys/` | The agent skill: rules for working near a pending authentication |
| [`install-yubikey-auth.sh`](install-yubikey-auth.sh) | pam_u2f setup for polkit and sudo |
| [`install.py`](install.py) | Release install for this user: `make install` / `make uninstall`. Nothing installed points into the repo; `uninstall` restores what it replaced |
| `lib/` | The turn list (`turns.py`), the ssh gate (`gate.py`), the watchdog that holds and releases an ssh's turn, and the Python askpass (`askpass.py`), with their helpers |
| `ssh/` | `omarchy-auth-prompts.conf.in`, the `Match exec` block installed as `~/.ssh/omarchy-auth-prompts.conf` |
| `bin/` | Entry points: `auth-turn`, `omarchy-ssh-askpass`, `yk-has-cred`, and `pkexec-queued` (`pkexec` through the turn list; works around Quickshell 0.3.1 dropping overlapping polkit requests). Tests: `tests/test-pkexec-queued.sh` |
| `tools/` | `contact_sheet.py`: every dialog state rendered on a plain backdrop (see below) |
| `handoffs/` | Tasks for other agents, e.g. the local Quickshell patch (nothing sent upstream) |

History before 2026-10-05 is the old tower's `yubikey/` and `skills/security-keys/`, carried over
from `ntwest/machine-configuration-omarchy-tower` with `git filter-repo`.

## Python and the gate

Runtime code uses the system `/usr/bin/python3` and the standard library only (Arch's rolling
`python`, 3.14 now; `requires-python = ">=3.14"` is a minimum). The dialogs call their helpers by
that absolute path, not through `PATH`, where mise's Python comes first.

```bash
make gate   # ruff + basedpyright, both strict (the writing-python baseline)
make test   # pytest, polkit-dialog/test-model.js, tests/test-pkexec-queued.sh
```

Add `BUILD_SCRATCH_ROOT=/mnt/build-scratch` to the Git-ignored `.env.just` to put
temporary files on the local SSD when running `just test` or `just build`.
Without an override these recipes use `TMPDIR`, falling back to `/tmp`.
`just clean` uses the same root and removes completed runs marked by this project.

In the gate: `lib/`, `install.py`, the `bin/*` entry points (`auth-turn`, `omarchy-ssh-askpass`,
`yk-has-cred`), `tools/`, `polkit-dialog/fido_locks.py`, `security-key-status.py`,
`pam-u2f-trace.py`, `tests/`.
Left out on purpose: `fido-wait-free.py` (replaced by the PAM turn waiter in project C; the old
tower's installed copy keeps working), `fido-contention-watch.py` (root service, not ported),
`research/` and `live-test/` (one-off tools). The pytest suite runs the helpers against a fake
`/sys`, `/dev` and `/proc` tree (`tests/conftest.py`); nothing opens a security key.

## Touch-only non-root SSH on main and Legion

Since 2026-11-12, `ntw` uses separate `ssh:ntw-touch` credentials for main ↔ Legion
and both clients → basement. On 2026-11-14, Asus joined the touch-only setup and all three
clients received 0408 alongside 0406 and 0407. Main
refuses root SSH. The separate Legion and basement root paths keep their existing
PIN-required credentials. Asus also retains PIN verification for root SSH.

The main machine-configuration repository owns the public SSH snapshots and restore workflow.
See its [SSH runbook](https://github.com/ntwest/machine-configuration-omarchy-main/blob/master/ssh/README.md).
Each client keeps three private key handles at
`~/.ssh/id_ed25519_sk_ntw_touch_0406`, `_0407` and `_0408`, mode `600`. Handles are not in Git.

The [0408 enrollment record](docs/proof/2026-11-14-yubikey-0408-enrollment.md) records the four-machine
installation, physical results and remaining checks.

`desktop-ssh laptop`, `desktop-ssh main` and `desktop-ssh basement` use ordinary
SSH aliases with the desktop prompt environment. That wrapper and its installer
are maintained in the main configuration repo's `ssh/` directory. The files
survive reboot; desktop prompts need a logged-in graphical session. Fresh logins
passed in all four requested directions and main ↔ Legion passed after swapping
keys. A post-reboot login test has not been run.

### Which key ssh offers: model ID and serial

`yk-has-cred` picks the key file whose YubiKey is plugged in. It reads
`~/.ssh/yubikey-aaguids`, one line per key file:

```text
<aaguid> <keyfile> [serial]
d7781e5de35346aaafe23ca49f13332a ~/.ssh/id_ed25519_sk_ntw_touch_0407 REDACTED-NFC-A
ff4dac45ede84ec2acedcf66103f4335 ~/.ssh/id_ed25519_sk_ntw_touch_0406 REDACTED-NANO-C
```

The AAGUID is a model ID, so it cannot tell two keys of the same model apart. The serial
can. `yk-has-cred` reads it with Yubico's GET DEVICE INFO command over the FIDO interface,
under the same libfido2 lock, with no PIN, no touch and no `ykman`. A line with a serial
matches only that key. A line without one matches on model ID alone, as before. A key whose
serial cannot be read, such as a non-Yubico key, also falls back to model ID. A key whose
serial is readable but different is rejected. Added 2026-11-13 in `ded8da1`.

To add a key, read its AAGUID with `fido2-token -I /dev/hidrawN` and its serial with
`ykman list --serials`, then add a line on every client.

## Optional reusable seat-signing sessions

The optional seat-signing feature reuses a private SSH connection to the requesting machine.
After its initial authentication, each onward authentication needs one labelled PIN-and-approval
card and one touch. Every job has a separate constrained signer and forwarded socket. Only `ntw`
is supported; basement root keeps its existing source restriction and forwarding prohibitions.

Feature releases add `ssh-seat-session`, `ssh-seat-job` and `ssh-seat-remote`. Ordinary releases
install none of these launchers. Build a feature release with `install.py build --seat-agent-bundle`
and the exact pinned production bundle. The installer verifies all release files, including Python
caches, and validates the bundle without starting the production signer. Local bundle and UI
checks precede opening authentication. A remote helper mismatch can be discovered only after
that authentication; it refuses before any onward signing.

Session lifetime defaults to 600 seconds and must remain finite. Reuse never renews it. A job
expires at the earlier of its requested deadline and the session deadline. Its default budget is
one issued signature; even a failed login can consume that signature. Each submitted PIN belongs
to one request, can be consumed once, and expires within five seconds if unconsumed.

```text
ssh-seat-session open --on laptop --ttl 600s
ssh-seat-session list
ssh-seat-job --on laptop --to ntw@basement --label "Laptop to basement" --ttl 600s -- ssh-seat-remote basement hostname
ssh-seat-session close --on laptop
```

A job announces an additional opening authentication when no compatible session exists. A lost
master fails without silently authenticating again. These sessions never reuse or manage ordinary
SSH or herdr ControlMasters. Lock, unknown lock state, session expiry or master loss cancels the
affected jobs. Cancellation prevents future signatures and stops owned processes; it cannot
revoke an already authenticated onward connection or guarantee that a detached destination
command stops.

The current four-machine user release is `20261107-ordinary-ssh-a754a36`. The
[deployment architecture](docs/architecture/remote-privilege-deployment.md) records exact artifacts and accepted cases.

The earlier seat-signing checkpoint used release `33dd196`.

The three approval panels reported exact version 3 with `completeContext`, `requestCleanup` and
`combinedApproval` true. That capability does not establish a complete local UI reload or delegated-signing acceptance.

Follow the [live validation runbook](plans/ssh-seat-signing-live-validation.md) for the four routes,
two successive jobs per destination, direct laptop baselines and transfer checks. Full physical acceptance remains pending.

The [reuse design](plans/ssh-seat-signing-reuse-design.md) describes the connection and PIN handoff boundaries.

The source refuses `BatchMode=yes` SSH without a live ControlMaster only when the SSH process owns a controlling terminal and its own `SSH_ASKPASS_REQUIRE` is not `force`. This keeps terminal keystrokes out of a PIN prompt. Detached SSH and calls that force Askpass queue normally. For terminal-owned BatchMode SSH, open the ordinary connection with plain SSH first; the BatchMode client can then use the live master. Herdr’s controlling-terminal handling remains separate owner work, and this gate never retries a connection. This behavior still awaits rollout. Enabling herdr integration or adding its requested connection-opening hotkey also remains separate work.

## One turn for every prompt

The [remote privilege architecture](docs/architecture/remote-privilege.md) describes approval from an enrolled seat with either owner key. The [roadmap](plans/README.md) holds the remaining acceptance work. Delegated SSH signing and remote polkit approval remain separate services with separate acceptance.

Two prompts must never be live at once: a PIN typed into the wrong one costs a YubiKey PIN retry
(3 in a row block the key until replugged, 8 permanently) or an account password attempt, a touch
can approve the wrong request, and concurrent access wedges the FIDO applet for ~30 s.

- **The turn list** is a queue in `$XDG_RUNTIME_DIR/auth-turn/`; `auth-turn list` shows it. One
  entry is active; the others wait.

  For local routing, `pkexec-queued` takes a turn for a polkit request and holds it while the dialog
  is open. A waiting caller prints `waiting for another authentication to finish: <what>`.

  Selected remote and ordinary-SSH requests dispatch before this local turn. Their approval-seat
  controller owns authentication coordination.
- **ssh logins queue too.** `install.py install --ssh-config` adds one line at the top of
  `~/.ssh/config`: `Include ~/.ssh/omarchy-auth-prompts.conf`. That file holds a `Match ... exec`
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
- **The askpass** (`omarchy-ssh-askpass`, `lib/askpass.py`) only displays: the turn is the gate's.
  It takes the label, root warning and PIN tries from the turn entry, and says "unverified host"
  when there is none. See [`ssh-askpass/README.md`](ssh-askpass/README.md).
- **Session `SSH_ASKPASS`.** `--session-env` writes `~/.config/uwsm/env.d/50-omarchy-auth-prompts`
  (`export SSH_ASKPASS=~/.local/bin/omarchy-ssh-askpass`), taking effect at the next login, so ssh
  started without a terminal asks in the dialog.
- **Testing a fresh login.** `-o ControlPath=none` does not bypass `yk-has-cred`'s socket check
  (it reads the socket path itself); stop the master with `ssh -O exit old-tower` instead.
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
make install ARGS="--ssh-config --session-env"   # = /usr/bin/python3 -I install.py install ...
/usr/bin/python3 -I install.py status      # drift check
make uninstall               # puts back the symlinks, scripts and plugin copies it replaced
```

`install` needs a clean tree (`--allow-dirty` overrides), builds a release under
`~/.local/share/omarchy-auth-prompts/`, backs up what it replaces, and restarts the shell only
when no prompt is live. `--compare-yk-has-cred` prints the old and new `yk-has-cred` side by side
first. Rolling back to a release older than the `omarchy-auth-prompts` launcher removes that
launcher; use the checkout then.

Tests run in test mode (`OMARCHY_AUTH_PROMPTS_TEST=1` plus a runtime override): temporary
directories, a fake `pkexec`, no notifier, no shell. `make test` sets it. Outside test mode the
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
