# SSH between all three machines: design

Status: **design approved 2026-10-08, not started.** Decides [ssh-login-keys.md](ssh-login-keys.md):
**option 1, two YubiKey keys everywhere, from one list.** Option 3 (Tailscale SSH) was rejected so that
a login always needs the physical key: with it, whoever controls the Tailscale account or its policy
could grant a shell on every machine.

## Goal

From any of `omarchy-main`, `omarchy-basement` and `legion-laptop`, `ssh <other>` works, with a
YubiKey PIN + touch. Nothing else logs in: no passwords, no plain keys, no root password login.

## Pieces

| Piece | Design |
|---|---|
| Credentials | One resident `verify-required` `ed25519-sk` credential per YubiKey, application `ssh:ntw`. Exactly two public keys exist. Created with `ssh-keygen -t ed25519-sk -O resident -O verify-required -O application=ssh:ntw -C ntw@yk<N> -f ~/.ssh/id_ed25519_sk_ntw_yk<N>` |
| The list | `ssh/authorized_keys` in this repo, holding those two lines and nothing else. Every machine already has this repo (it provides `pkexec-queued`). Not GitHub's `ntwest.keys`: that would put login authority in the GitHub account, the same objection as Tailscale SSH |
| Server | Each machine repo's `ssh/install-ssh.sh` installs that list, plus the existing `10-key-only.conf` (only `ntw`, sk keys only, no passwords, no root) and ufw port 22 on `tailscale0` only. The old tower already runs this; omarchy-main has it staged (`ssh/` in machine-configuration-omarchy-main) |
| Client | On each machine, `~/.ssh/config` has a `Host` entry per other machine (MagicDNS `HostName`, `HostKeyAlias` where a rename happened, `ControlMaster`), and `Match exec yk-has-cred` picks the `ntw` key file for the plugged-in YubiKey through `~/.ssh/yubikey-aaguids`. The key handle files come from `ssh-keygen -K` on each machine, once per YubiKey |
| Onward hops | No agent forwarding. Logged in to A and want C: from the machine with the key, `ssh -J A C`. Revisit if this is often in the way |

The two YubiKeys must keep different AAGUIDs (different models) for `yk-has-cred` to tell them apart;
today `ff4dac45…` and `d7781e5d…`.

## Rollout

Key operations (`ssh-keygen -K`, `ykman`, a YubiKey login) never run while a `pkexec` may be waiting
([security-keys rules](../skills/security-keys/)); each one is announced and run on its own.

1. On omarchy-main, create the `ssh:ntw` credential on each YubiKey; commit the two public keys to
   `ssh/authorized_keys`.
2. **Old tower:** append the two lines to its `authorized_keys` next to the existing four. Test
   omarchy-main → basement with the new key files.
3. **omarchy-main:** replace the staged key list in `ssh/` with this repo's list (plus, for now, the
   old tower's current client keys so it can still get in), run `install-ssh.sh`. Run
   `ssh-keygen -K` on the basement, set its client config, test basement → omarchy-main.
4. **Laptop:** joins during its Omarchy reinstall
   (machine-configuration-omarchy-main `docs/plans/2026-10-08-laptop-omarchy-migration.md`).
5. **Retire the old keys** once all six directions work: every machine's `authorized_keys` becomes
   exactly the list; delete the `ssh:tower` and `omarchy-main-yk1/-yk2` resident credentials
   (`ykman fido credentials delete`) and their key files; delete the old tower's
   `omarchy-main-setup` key.

Each sshd change: `sshd -t`, then reload (open sessions survive), with a local console kept open.

## Done when

- All six directions log in with PIN + touch, on either YubiKey.
- On each machine: `ssh -o PubkeyAuthentication=no ntw@<it>` and a login with a plain ed25519 key
  are both refused; port 22 is closed from the LAN.
- Each YubiKey holds one SSH credential (`ykman fido credentials list`).

## Out of scope

`sudo`/`pkexec` over SSH: [remote-ssh-auth.md](remote-ssh-auth.md).
