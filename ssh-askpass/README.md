---
kind: process
status: active
last_verified: 2026-10-05
---

# SSH askpass in the polkit dialog's style

Lets anything without a terminal (Claude, a script) open a YubiKey SSH login: OpenSSH asks for
the key's PIN and shows the touch notice in an Omarchy shell dialog that looks like `ntw.polkit`
(dimmed screen, themed card, label pill, key glyph, pulsing key while waiting). Built and
tested 2026-10-05: a fresh `verify-required` login to the old tower, PIN + touch, 8 s.

Seat SSH logins and remote root approval now belong to the remote-approval seat key service. The
older seat-signing jobs (`ssh-seat-job`, `ssh-seat-remote`) and `yk-ssh` were retired on 2026-12-01;
their source is gone and the installer refuses a release that ships them. `authprompts/ssh/askpass.py` still
carries the delegated-card code those jobs used; it is no longer reachable from any installed
program.

| Piece | Installed as | What |
| --- | --- | --- |
| `plugin/` | `~/.config/omarchy/plugins/ntw.ssh-askpass` (symlink), enabled | `panel` plugin, `keepLoaded`. Surfaces, font and key glyph come from `[polkit]` in `shell.toml`, like the polkit dialog, but the accent and border are the **opposite hue of the theme's polkit accent** (lightness held in 0.58–0.72; Matte Black's orange `#e68e0d` gives `#3983ef`), so a remote login never passes for a local root prompt and it follows theme changes. Grey themes (saturation < 0.2) get a fixed `#3fa7d6`. Override with `[ssh-askpass] accent` / `border`. The pill reads `Authorize SSH: root@omarchy-basement (key ntw-nfc-a)`, in near-black bold text on a solid accent fill (fixed near-black, so light themes stay readable); `[ssh-askpass] label-style = "plain"` gives accent text on the card background instead, like the polkit label (`SSH_ASKPASS_LABEL_STYLE` previews either) and the touch card says `Touch your security key to log in` (`Touch the blinking key to log in` with 2+ keys). The key pulses only with 2+ FIDO keys plugged in, following the polkit dialog's `[polkit] security-key-icon-blink` (always \| multiple \| never); the askpass counts keys with `ntw.polkit`'s `security-key-status.py --count`, a sysfs scan that opens no device. A `root@` login adds a `!! SSH ROOT ACCESS REQUESTED !!` box, white on solid red `#b91c1c`, between the label and the card (override: `[ssh-askpass] root-warning`, `root-warning-text`) |
| `omarchy-ssh-askpass` | `~/.local/bin/` (release launcher for `bin/omarchy-ssh-askpass`, `authprompts/ssh/askpass.py`) | The `SSH_ASKPASS` program. `SSH_ASKPASS_PROMPT=none` (touch) summons the key and waits to be killed; a PIN prompt gets a hidden field; passphrase prompts show as "SSH passphrase" with the key file under the card; git's HTTPS prompts as "Authorize git: &lt;site&gt;"; agent `confirm` is refused |

The program is display only: the turn is taken by the ssh gate (see the top-level README). It
reads the pill's label, the root warning and the PIN tries from the turn entry of its parent ssh
(matched by pid and start time), never from the environment, so a ProxyJump's inner ssh cannot
borrow another host's label. With no such entry the pill says "unverified host". Text a server sends
(keyboard-interactive) is shown as text marked "Server asks:", never in the PIN field. The card
shows "Only N PIN tries left" from the key's counter, and a queue line "Next: &lt;label&gt; (&lt;requester&gt;)"
when others wait. The touch card appears 1 s late, so ssh's doomed no-PIN try does not flash it.
Preview any state with the `"preview": true` payload or `tools/contact_sheet.py`.

```bash
SSH_ASKPASS=omarchy-ssh-askpass SSH_ASKPASS_REQUIRE=force ssh -fN <host>   # PIN + touch in the dialog
```

## How the answer travels

The askpass makes a FIFO (`mkfifo -m 600`) in `$XDG_RUNTIME_DIR/omarchy-auth-prompts/ssh-askpass/` (0700) and summons
the plugin with a JSON payload holding the prompt, label and the FIFO's path, never the answer.
The plugin writes `OK:<answer>` or `CANCEL` into the FIFO on a child's **stdin**, so the PIN is
not on any command line or in shell IPC. The write is guarded with `[ -p ] && [ -O ]` and a 5 s
`timeout`: if the askpass has gone, a plain `cat > path` would create a regular file holding the
PIN. The plugin also refuses any reply path outside `/run/user/<uid>/omarchy-auth-prompts/ssh-askpass/r.*`.
The askpass gives up after 120 s; Escape cancels.

## Rules

- ssh goes through libfido2: **never open a security-key SSH login while a `pkexec` may be
  waiting** (the `security-keys` rule). Sequential is fine.
- To test a fresh login next to a live ControlMaster, pass `-o ControlMaster=no -o ControlPath=none`.
- The card wants the YubiKey PIN, not the account password; a wrong one costs a PIN try.

## Editing the plugin

It is `keepLoaded`, so the running shell keeps its first compiled copy: neither a file save,
`rescanPlugins`, nor disable/enable picks up QML changes. Run `omarchy-restart-shell` (the bar
blinks; windows are untouched) with no `pkexec` in flight, since the polkit agent restarts too.
