---
kind: research
status: active
owner: ntw
created: 2026-10-07
last_verified: 2026-12-05
---

# Proposal: Omarchy owns its PAM files and renders them from a profile

Status: an idea for Omarchy upstream, not built here. Rechecked 2026-12-05: Omarchy's setup and
remove scripts still edit the files with `sed` as described below. This project (omarchy-auth-prompts, C2 spec
amendment v2.4) works with the files as Omarchy's scripts leave them today, and documents here how
the same result could be had more simply if Omarchy rendered them itself.

## The problem today

Omarchy configures authentication by editing PAM files in place with `sed`:

| script | file | edit |
| --- | --- | --- |
| `omarchy-setup-security-fido2` | `/etc/pam.d/sudo`, `/etc/pam.d/polkit-1` | `sed -i '1i auth sufficient pam_u2f.so cue authfile=/etc/fido2/fido2'` (or a heredoc when polkit-1 is missing) |
| `omarchy-setup-security-fingerprint` | the same two | `sed -i '1i auth sufficient pam_fprintd.so'`, then the clamshell gate inserted before `pam_fprintd` |
| migration `1784818437.sh` | the same two | the clamshell gate, for setups from before it existed |
| `omarchy-remove-security-fido2` / `-fingerprint` | the same two | `sed -i '/pam_u2f\.so/d'`, `'/pam_fprintd\.so/d'`, `'/omarchy-hw-laptop-closed/d'` |
| `install/config/increase-lockout-limit.sh` | `system-auth`, `sddm-autologin` | `pam_faillock` options |
| `install/login/sddm.sh` | `sddm` | drops `pam_gnome_keyring` |

What follows from that:

- **The order is an accident of history.** FIDO2 set up first and then the reader gives `gate, pam_fprintd, pam_u2f`. The other way round, `1i` puts `pam_u2f` on top: `pam_u2f, gate, pam_fprintd`. The user never chose either.
- **Nobody owns the file.** `/etc/pam.d/polkit-1` belongs to no package; the polkit package ships `/usr/lib/pam.d/polkit-1`, and `/etc` shadows it once anything writes there. Every tool that wants a line (this project's queue waiter, a future PIN option) must recognise every shape the scripts can leave, and must survive later `sed` edits made under it. `install.py --system` here does exactly that: it recognises five known shapes and refuses the rest.
- **Removal is a pattern delete.** A `/pam_u2f\.so/d` also takes out any other line that mentions the module, such as a commented example or a second, deliberately different entry.
- **There is no record of intent.** The file is the only state, so no tool can answer "what did the user ask for", and nothing can repair drift.

## The proposal: one declarative profile, one renderer

Like Fedora's `authselect`, Omarchy keeps a small **profile** of what the user chose and **renders** the files it owns from it. It never edits them in place.

### The profile

`/etc/omarchy/auth.toml` (root-owned, 0644):

```toml
# Written only by omarchy-auth; edit with `omarchy-auth set ...` or the settings menu.
version = 1

[methods]
fido2 = true            # pam_u2f with the key list in /etc/fido2/fido2
fingerprint = true      # pam_fprintd, behind the clamshell gate on laptops
order = "key-first"     # "key-first" | "finger-first"; only used when both are on
fido2_pin = false       # pam_u2f pinverification=1 (C3's optional PIN)

[services]              # which stacks get the methods
sudo = true
polkit = true

[extensions]            # lines other projects may place, at fixed slots (see below)
polkit_queue = "/usr/local/lib/omarchy-auth-prompts/bin/auth-turn-pam"
```

### The renderer

One tool, `omarchy-auth`, the only writer of `/etc/pam.d/{sudo,polkit-1}` (and of
`/etc/pam.d/omarchy-lock-fingerprint`):

```text
omarchy-auth show                      # the profile, and whether each file matches it
omarchy-auth set fido2 on|off
omarchy-auth set fingerprint on|off
omarchy-auth set order key-first|finger-first
omarchy-auth set fido2-pin on|off
omarchy-auth extension set polkit_queue <absolute root-owned path> | unset
omarchy-auth apply [--dry-run]         # render, diff, back up, write (temp + fsync + rename)
omarchy-auth check                     # exit 1 on drift (a file edited by hand); never rewrites
omarchy-auth adopt                     # migration: read today's files into a profile
```

Each `set` changes the profile and runs `apply`. `apply` renders each owned file from a template
with fixed **slots**:

```text
#%PAM-1.0
# Rendered by omarchy-auth from /etc/omarchy/auth.toml. Do not edit: run omarchy-auth.
{{ slot "before-methods" }}            # extensions (the polkit queue waiter, N computed)
{{ methods in profile order }}         # pam_u2f cue [pinverification=1] / gate + pam_fprintd
auth      required  pam_unix.so        # polkit-1; sudo: auth include system-auth
account   required  pam_unix.so
password  required  pam_unix.so
session   required  pam_unix.so
```

The renderer computes every jump itself. The clamshell gate's `success=1` skips `pam_fprintd`;
an extension in `before-methods` that must skip the methods gets `success=N`, with N the number
of method lines. No other tool has to count lines or recognise shapes.

### What the scripts and the menu become

- `omarchy-setup-security-fido2`: register the key, then `omarchy-auth set fido2 on`.
- `omarchy-setup-security-fingerprint`: enroll and verify, then `omarchy-auth set fingerprint on`.
- `omarchy-remove-security-*`: `omarchy-auth set fido2 off` / `set fingerprint off`, then the package and data clean-up as today.
- **Settings menu** (`omarchy-menu`, Security): "Sign-in order: key first / fingerprint first", which runs `omarchy-auth set order ...` through the menu's usual privileged path, plus "FIDO2 PIN for sudo/polkit: on/off".
- `omarchy-auth check` runs in `omarchy update`'s health checks and reports drift instead of
  silently fighting it.

### Migration from today's sed edits

A one-time migration runs `omarchy-auth adopt`:

1. Read `/etc/pam.d/{sudo,polkit-1}` and recognise the shapes the old scripts produce: `pam_u2f` alone; gate + `pam_fprintd`; both, in either order; old fingerprint setups without the gate. Read `pinverification=1` from the `pam_u2f` line. The order comes from which method is on top.
2. If a file is a recognised shape plus only known extra lines (this project's waiter line, which it maps to `extensions.polkit_queue`), write the profile and render. The rendered file must be identical to the adopted one, apart from the header comment and normalised whitespace. Otherwise `adopt` refuses, and the migration says so.
3. If a file has anything else (hand edits), leave it alone, write the profile with `managed = false` for that service, and print the diff the renderer would make. The user opts in with `omarchy-auth apply --force <service>` after reading it.
4. Back up every file before the first render under `/var/lib/omarchy-auth/backups/`, as this project does today.

Because rendering is deterministic, a later `omarchy-auth check` catches any `sed` an old script or a user still runs, and `apply` fixes it.

## How this project would plug in

- **The queue waiter** (`auth-turn-pam`) would stop editing `polkit-1`. `install.py install --system` would run `omarchy-auth extension set polkit_queue /usr/local/lib/omarchy-auth-prompts/bin/auth-turn-pam`, and `uninstall --system` would run `extension unset`. The renderer places the line in the `before-methods` slot and computes N. The waiter's own runtime check (`pam_waiter.waiter_shape`) stays as defence in depth, but it would only ever see rendered shapes.
- **The root helpers** (`auth-prompts-apply --order … | --pin required` behind `org.ntw.auth-prompts.apply`, `allow_active` yes, and `auth-prompts-pin-off` behind `org.ntw.auth-prompts.pin-off`, `auth_admin`) would be replaced by Omarchy's own `omarchy-auth set order` / `set fido2-pin`. Its polkit actions would be split the same way, by security direction: changes that keep or strengthen authentication need no password in the active session, and any change that weakens it (the PIN off, a method removed) needs an administrator. The settings menu and the polkit plugin's `[polkit] auth-order` and `security-key-pin` would call `pkexec omarchy-auth set …`. This project would drop its helper, its policy file and the shape-recognition code in `pam_edit.reorder`.
- **C3's optional PIN** (`[polkit] security-key-pin`) would be `omarchy-auth set fido2-pin on|off`, instead of this project's helper adding or removing `pinverification=1` on the `pam_u2f` line.
- **`install --system --check`** would ask `omarchy-auth check` and `omarchy-auth show`, instead of parsing the file.

Until Omarchy has something like this, this project keeps its narrow, shape-checked edits: a
single line inserted, a reorder of exactly the known lines, both with backups and post-conditions.
Everything else it refuses.
