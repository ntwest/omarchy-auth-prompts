# SSH logins: one set of keys instead of per-machine credentials

Status: **decided 2026-10-08: option 1**, see [ssh-mesh-design.md](ssh-mesh-design.md). Research written 2026-10-05. Written by the omarchy-main build session
(machine-configuration-omarchy-main) for whoever picks up SSH here. Nothing below is installed on
omarchy-main yet. Related: [remote-ssh-auth.md](remote-ssh-auth.md) (sudo/pkexec *over* SSH, a
separate problem that none of the options below solves).

## Why this note exists

Hardening inbound SSH on omarchy-main was about to copy the old tower's pattern: a hand-kept
`~/.ssh/authorized_keys` per machine, with a separate resident credential per destination
(`ssh:tower`, `ntw@omarchy-main-yk1`/`-yk2`, ...). The user asked for something more general than
"tossing around keys". This note records the current state and the options so the decision can be
made here, where the YubiKey work lives.

## Current state (checked 2026-10-05)

### omarchy-main (inbound)

- `sshd` enabled, **Arch defaults**: `PasswordAuthentication` unset (so yes), only
  `KbdInteractiveAuthentication no`. Listening on `0.0.0.0:22` and `[::]:22`.
- ufw allows 22 from `192.168.0.0/24` (per the machine skill; not re-read today, needs root).
- `~/.ssh/authorized_keys` holds one plain key: the old tower's temporary
  `omarchy-main-setup` key, `SHA256:zer4bLIEckyH+J/6J01YPBpFPm+XpGwjOWPlSJ0ZLGY`. Its private half
  is `old-tower:~/.ssh/omarchy-main-setup`.
- **Staged, not installed:** `ssh/` in machine-configuration-omarchy-main (commit `aa67868`):
  the old tower's `10-key-only.conf` unchanged, an `authorized_keys` with four
  `verify-required` sk keys, and `install-ssh.sh` (backup, `sshd -t`, reload, ufw swap to
  `tailscale0`, `--rollback`). Writing `~/.ssh/authorized_keys` from an agent was blocked by the
  permission classifier, so the user runs it. **Hold it until this note's decision**: option 1
  below would change its key list, option 3 would replace it.

### omarchy-main (outbound) and the old tower

- omarchy-main logs in to the old tower with `~/.ssh/id_ed25519_sk_yk1`/`_yk2` (one resident
  credential per YubiKey, made for that purpose), picked by `Match exec` →
  `~/.local/bin/yk-has-cred` via `~/.ssh/yubikey-aaguids`; `ControlMaster` keeps one login.
- The old tower's `authorized_keys` has four `verify-required` sk lines: `0406 (laptop key) to
  tower` (`SHA256:ukHldJmJ…`), `0407 to tower` (`SHA256:8Us2nhMh…`), `ntw@omarchy-main-yk1`
  (`SHA256:C3K7oHJe…`), `ntw@omarchy-main-yk2` (`SHA256:hVwkPksJ…`). Its sshd is key-only, port 22
  on `tailscale0` only (`office-tower-omarchy` `ssh/README.md`, 2026-09-14).
- So the same two YubiKeys already carry **at least two SSH credentials each** (`ssh:tower` and
  the omarchy-main ones), and every new machine pair has meant a new credential plus a hand edit.

## Options

### 1. Two keys everywhere, from one list (recommended by the build session)

- One resident credential per YubiKey, used for every machine (e.g. application `ssh:ntw`), so
  exactly two public keys exist. Keep `verify-required` (PIN + touch).
- One canonical list: a file here (or in `host-python-tools`/`my-machines`), or GitHub's
  `https://github.com/ntwest.keys` (GitHub accepts `sk-ssh-ed25519`). Each machine installs it
  once; a new machine needs the list, not a new credential.
- Client side: `ssh-keygen -K` once per client to fetch the handles; `yk-has-cred` and the
  AAGUID map keep working (still one handle per physical key).
- Retire the per-pair credentials afterwards (`ykman fido credentials delete`, with the
  security-keys rules: no `pkexec` in flight).
- Cost: low. Security unchanged from today.

### 2. OpenSSH certificate authority

- A CA key (can be an sk key on a YubiKey; signing then needs a touch). Servers trust it once via
  `TrustedUserCAKeys` (+ `AuthorizedPrincipalsFile`); client keys are signed, optionally
  short-lived. Host certificates (`HostCertificate`, `@cert-authority` in `known_hosts`) remove
  host-key TOFU too.
- Most scalable, no `authorized_keys` at all. More moving parts (signing, renewal, protecting the
  CA) than three machines and two keys need.

### 3. Tailscale SSH

- `tailscale set --ssh` per machine; the tailnet policy's `ssh` rules decide who may log in where;
  `check` mode forces a recent re-authentication. sshd's own port can be closed.
- No keys to distribute at all. But login security becomes **the Tailscale account's**: as strong
  as its identity provider login. Only equivalent to today if that login itself requires the
  YubiKey or a passkey. Also depends on Tailscale's coordination service, and it does not solve
  pam_u2f over SSH ([remote-ssh-auth.md](remote-ssh-auth.md)).
- Interacts with this repo: no YubiKey prompt per SSH login, so `ssh-askpass` and the prompt queue
  matter less for SSH (they still matter for `pkexec`/`sudo`).

## Open question for the user

Is the Tailscale account's login protected by the YubiKey (or a passkey)? If yes, option 3 is the
most convenient and roughly as strong; if not, option 1.

## Constraints to respect (from `skills/security-keys/`)

- `ssh-keygen -K`, `ykman`, `fido2-*` and a YubiKey `ssh` login all touch the key: never while a
  `pkexec` may be waiting. Run key operations in their own command, announced.
- Keep a way back: install sshd changes with `sshd -t` and a reload (open sessions survive), and
  keep a local console/`sudo` path untouched while testing.
