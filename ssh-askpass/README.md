# SSH askpass in the polkit dialog's style

Lets anything without a terminal (Claude, a script) open a YubiKey SSH login: OpenSSH asks for
the key's PIN and shows the touch notice in an Omarchy shell dialog that looks like `ntw.polkit`
(dimmed screen, themed card, label pill, key glyph, pulsing key while waiting). Built and
tested 2026-10-05: a fresh `verify-required` login to the old tower, PIN + touch, 8 s.

| Piece | Installed as | What |
|---|---|---|
| `plugin/` | `~/.config/omarchy/plugins/ntw.ssh-askpass` (symlink), enabled | `panel` plugin, `keepLoaded`. Surfaces, font and key glyph come from `[polkit]` in `shell.toml`, like the polkit dialog, but the accent and border are the **opposite hue of the theme's polkit accent** (lightness held in 0.58–0.72; Matte Black's orange `#e68e0d` gives `#3983ef`), so a remote login never passes for a local root prompt and it follows theme changes. Grey themes (saturation < 0.2) get a fixed `#3fa7d6`. Override with `[ssh-askpass] accent` / `border`. The pill reads `Authorize SSH: root@office-tower-omarchy (key yk2)`, in near-black bold text on a solid accent fill (fixed near-black, so light themes stay readable); `[ssh-askpass] label-style = "plain"` gives accent text on the card background instead, like the polkit label (`SSH_ASKPASS_LABEL_STYLE` previews either) and the touch card always says `Touch your YubiKey to log in` (`Touch the blinking key to log in` with 2+ keys). The key pulses only with 2+ FIDO keys plugged in, following the polkit dialog's `[polkit] security-key-icon-blink` (always | multiple | never); the askpass counts keys with `ntw.polkit`'s `security-key-status.py --count`, a sysfs scan that opens no device. A `root@` login adds a `!! SSH ROOT ACCESS REQUESTED !!` box, white on solid red `#b91c1c`, between the label and the card (override: `[ssh-askpass] root-warning`, `root-warning-text`) |
| `omarchy-ssh-askpass` | `~/.local/bin/` (symlink) | The `SSH_ASKPASS` program. `SSH_ASKPASS_PROMPT=none` (touch) summons the key and waits to be killed; a prompt containing `PIN` gets a hidden field, anything else a visible one; agent `confirm` is refused |
| `yk-ssh` | `~/.local/bin/` (symlink) | `ssh` with `SSH_ASKPASS_REQUIRE=force` and stdin closed. The pill's `user@hostname` comes from `ssh -G` (which also runs `yk-has-cred`'s device check); `SSH_ASKPASS_LABEL` overrides it |

```bash
yk-ssh -fN old-tower        # open the ControlMaster socket: PIN + touch in the dialog
```

## How the answer travels

The askpass makes a FIFO (`mkfifo -m 600`) in `$XDG_RUNTIME_DIR/ssh-askpass/` (0700) and summons
the plugin with a JSON payload holding the prompt, label and the FIFO's path, never the answer.
The plugin writes `OK:<answer>` or `CANCEL` into the FIFO on a child's **stdin**, so the PIN is
not on any command line or in shell IPC. The write is guarded with `[ -p ] && [ -O ]` and a 5 s
`timeout`: if the askpass has gone, a plain `cat > path` would create a regular file holding the
PIN. The plugin also refuses any reply path outside `/run/user/<uid>/ssh-askpass/r.*`.
The askpass gives up after 120 s; Escape cancels.

## Rules

- ssh goes through libfido2: **never run `yk-ssh` while a `pkexec` may be waiting** (the
  `security-keys` rule). Sequential is fine.
- While the `old-tower` ControlMaster socket is alive, `yk-has-cred` offers no key (by design), so a
  second, independent login needs `-o ControlPath=none -i ~/.ssh/id_ed25519_sk_ykN`.

## Editing the plugin

It is `keepLoaded`, so the running shell keeps its first compiled copy: neither a file save,
`rescanPlugins`, nor disable/enable picks up QML changes. Run `omarchy-restart-shell` (the bar
blinks; windows are untouched) with no `pkexec` in flight, since the polkit agent restarts too.
