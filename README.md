# omarchy-auth-prompts

The YubiKey and authentication-prompt work for the user's two Omarchy towers: the custom polkit
dialog, the SSH askpass dialog, the guards that keep two programs off the key at once, and the
notes on how all of it fits together. **Single source for both machines** since 2026-10-05; each
machine's config repo records only what is installed there and points here.

| Machine | Role | Notes |
|---|---|---|
| `omarchy-main` | New main desktop | [`machines/omarchy-main.md`](machines/omarchy-main.md) |
| `office-tower-omarchy` | Basement server (Jellyfin, Immich) | [`machines/office-tower-omarchy.md`](machines/office-tower-omarchy.md) |

## What is here

| Path | What |
|---|---|
| [`polkit-dialog/`](polkit-dialog/) | `ntw.polkit`, a clone of Omarchy's `omarchy.polkit` shell plugin: YubiKey touch/PIN states, orphan and contention detection, optional reversed label. Plus the helpers it ships with (`security-key-status.py`, `fido_locks.py`, `pam-u2f-trace.py`) and the root-side guards (`fido-wait-free`, `fido-contention-watch`) |
| [`ssh-askpass/`](ssh-askpass/) | `ntw.ssh-askpass` shell plugin, `omarchy-ssh-askpass` and `yk-ssh`: YubiKey PIN and touch prompts for ssh in a polkit-style dialog, so a session without a terminal can open a YubiKey login |
| [`plans/`](plans/) | Design notes and investigations (device contention, the dialog, remote SSH auth, LUKS, ...) |
| [`skills/security-keys/`](skills/security-keys/) | The agent skill: rules for working near a pending authentication |
| [`install-yubikey-auth.sh`](install-yubikey-auth.sh) | pam_u2f setup for polkit and sudo |
| [`bin/pkexec-queued`](bin/pkexec-queued) | `pkexec`, one at a time (lock held for the authentication only); works around Quickshell 0.3.1 dropping overlapping polkit requests. Tests: `tests/test-pkexec-queued.sh` |
| [`handoffs/`](handoffs/) | Tasks for other agents, e.g. the local Quickshell patch (nothing sent upstream) |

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

In the gate: `polkit-dialog/fido_locks.py`, `security-key-status.py`, `pam-u2f-trace.py`, `tests/`.
Left out on purpose: `fido-wait-free.py` (replaced by the PAM turn waiter in project C; the old
tower's installed copy keeps working), `fido-contention-watch.py` (root service, not ported),
`research/` and `live-test/` (one-off tools). The pytest suite runs the helpers against a fake
`/sys`, `/dev` and `/proc` tree (`tests/conftest.py`); nothing opens a security key.

## In progress: one turn for every prompt

Two prompts must never be live at once: a PIN typed into the wrong one costs a YubiKey PIN retry
(3 in a row block the key until replugged, 8 permanently) or an account password attempt, a touch
can approve the wrong request, and concurrent access wedges the FIDO applet for ~30 s.

- **Polkit vs polkit is NOT serial.** Quickshell 0.3.1 activates a second request at once,
  replacing the live one, and deleting it when the first finishes: its `pkexec` hangs. That is
  the "lost request". See `docs/superpowers/specs/2026-10-05-auth-prompt-queue-review.md`.
- **Polkit vs SSH** is not. The plan: a shared turn list in `$XDG_RUNTIME_DIR/auth-turn/`; the
  SSH askpass waits for its turn before asking for the PIN, and a `pam_exec` waiter before
  `pam_u2f` (`fido-wait-free`, extended) holds a polkit request's key check until its turn. The
  dialogs only display: the active prompt, "Waiting: finish *X* first" for the rest, a count.
  Dialog code cannot do the holding back: Quickshell starts PAM before telling the QML.
- **Requests cancelled while the screen is locked** (deliberate: a touch at the lock screen would
  approve an unseen request) should be impossible to miss afterwards.

## Rules

Read [`skills/security-keys/SKILL.md`](skills/security-keys/SKILL.md) before running any
libfido2 tool, editing `/etc/pam.d/*`, or restarting the shell while a `pkexec` may be waiting.
