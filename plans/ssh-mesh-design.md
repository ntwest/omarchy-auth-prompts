---
kind: plan
status: partial
owner: ntw
created: 2026-10-08
last_verified: 2026-12-05
---

# SSH between all three machines: design

Status: **design approved 2026-10-08, revised after review the same day, not started.** Decides
`plans/ssh-login-keys.md` (retired 2026-11-14; in Git at `ce94c33`): **option 1, two YubiKey keys everywhere, from one list.**
Option 3 (Tailscale SSH) was rejected so that a login always needs the physical key: with it,
whoever controls the Tailscale account or its policy could grant a shell on every machine.

## Goal

Approved extension: [approve remote SSH logins at the owner's seat](../docs/_archive/retired-privilege-20261201/plans/ssh-seat-signing-design.md).
Its private feasibility proof is complete; production implementation and installation remain pending.
Agent forwarding remains disabled by default.

From any of `omarchy-main`, `omarchy-basement` and `omarchy-legion-laptop` (was `legion-laptop` under Mint), `ssh <other>` works, with a
YubiKey PIN + touch. Nothing else logs in: no passwords, no plain keys, no root password login.

**A YubiKey is required on the client, the basement included.** Logging in *from* the basement
means carrying a YubiKey down to it; the user confirmed this 2026-10-08. Both keys normally live with
omarchy-main and the laptop (`machines/omarchy-main.md`).

## Pieces

| Piece | Design |
| --- | --- |
| Credentials | One resident `verify-required` `ed25519-sk` credential per YubiKey, application `ssh:ntw`. Exactly two public keys exist. Files and comments are named by serial: `~/.ssh/id_ed25519_sk_ntw_0406` and `_0407`, comment `ntw@yk-0406` / `ntw@yk-0407` |
| The list | `ssh/authorized_keys` in this repo: those two lines, no blank lines, nothing else. On each machine it is read from this repo's checkout at `/mnt/work/projects/omarchy-auth-prompts` (omarchy-main), the basement's and the laptop's own checkouts (path recorded in each machine repo's `ssh/README.md`). Not GitHub's `ntwest.keys`: that would put login authority in the GitHub account, the same objection as Tailscale SSH |
| Server | Each machine repo's `ssh/install-ssh.sh`, changed to take `--keys <path>` (the list above) instead of its own repo's copy, installs the list, the existing `10-key-only.conf` (only `ntw`, sk keys only, no passwords, no root) and ufw port 22 on `tailscale0` only. The old tower already runs this setup; omarchy-main has it staged (`ssh/` in machine-configuration-omarchy-main). The installer must also work on a fresh machine: back up `authorized_keys` only if it exists, `systemctl enable --now sshd`, and refuse to finish if `ufw status` is not active |
| Root on the basement | Unchanged in scope: only from omarchy-main's Tailscale IP, aliases `old-tower-root` / `basement-root` (the basement repo's `ssh/root-from-omarchy-main/`). Its key list switches to the same two `ssh:ntw` keys in step 2 |
| Client | On each machine, `~/.ssh/config` has a `Host` entry per *other* machine (MagicDNS `HostName`, `HostKeyAlias` where a rename happened, `ControlMaster`), and `Match host <peer> exec "yk-has-cred <file> <socket>"` lines for every peer pick the key file for the plugged-in YubiKey through `~/.ssh/yubikey-aaguids` (AAGUID → file). The key handle files come from `ssh-keygen -K` on each machine |
| Onward hops | No agent forwarding. Logged in to A and want C: from the machine with the key, `ssh -J A C` (two PIN + touch prompts unless a ControlMaster to A is already open). Revisit if this is often in the way |

The two YubiKeys must keep different AAGUIDs for `yk-has-cred` to tell them apart: today
`d7781e5d…` is `0407` (YubiKey 5 NFC, serial REDACTED-NFC-A, read with `ykman list` and
`fido2-token -I` on 2026-10-09), and `ff4dac45…` is `0406` (5C Nano, serial REDACTED-NANO-C, read the same
way). Step 1 done 2026-10-09: `ssh/authorized_keys` here holds both keys. Names and serials: `machines/omarchy-basement.md`.

## Progress

- **Step 1 done 2026-10-09:** both credentials made on omarchy-main; `ssh/authorized_keys` here.
- **Step 2, keys added 2026-10-09:** the basement's `/home/ntw/.ssh/authorized_keys` and root's
  list (`from="100.64.0.10"`, plus `no-agent-forwarding,no-port-forwarding,no-X11-forwarding` like
  its existing root lines) have both `ssh:ntw` keys appended over `basement-root` (backups
  `authorized_keys.bak-<time>` beside each). Not yet: omarchy-main's basement `Match host` lines
  still use the old `id_ed25519_sk_yk1`/`_yk2`; no login with the new keys tried yet; the basement
  repo's `ssh/README.md` key table not updated.
- **Laptop (step 4), mostly done 2026-10-09:** `omarchy-legion-laptop` accepts both keys (ntw, and
  root from omarchy-main); omarchy-main has `Host omarchy-legion-laptop`/`laptop`/`laptop-root`;
  the laptop's `~/.ssh/config` has `main` and `basement` with `0406`'s handle (`0407`'s not fetched
  yet). Tested: omarchy-main → laptop (both keys), laptop → itself (`yk-ssh localhost`). Not yet:
  laptop → omarchy-main (needs step 3), laptop → basement.

Key operations (`ssh-keygen`, `ykman`, a YubiKey login) never run while a `pkexec` may be waiting
([security-keys rules](../skills/security-keys/)); each one is announced and run on its own, with
**only one YubiKey plugged in**.

1. **Create the credentials** on omarchy-main, one YubiKey at a time:
   `ssh-keygen -t ed25519-sk -O resident -O verify-required -O application=ssh:ntw -C ntw@yk-<serial> -f ~/.ssh/id_ed25519_sk_ntw_<serial>`.
   Read each key's serial (`ykman list --serials`) and AAGUID (`fido2-token -I`), add the AAGUID →
   file line to `~/.ssh/yubikey-aaguids`, commit the two `.pub` lines to `ssh/authorized_keys`.
2. **Old tower:** append the two lines to its `authorized_keys` next to the existing four, and to
   root's list. Point omarchy-main's basement `Match host` lines at the new files. Test
   omarchy-main → basement and `basement-root`, with each YubiKey.
3. **omarchy-main:** give `install-ssh.sh` the `--keys` option, run it with this repo's list. The
   basement's plain `omarchy-main-setup` key stops working here (sk keys only), which is intended.
   Carry a YubiKey to the basement: `ssh-keygen -K` there for each key, rename each output file to
   `id_ed25519_sk_ntw_<serial>` before the next run (both get the same generated name), write its
   `~/.ssh/yubikey-aaguids` and its `Host omarchy-main` + `Match host omarchy-main` blocks. Test
   basement → omarchy-main.
4. **Laptop:** joins during its Omarchy reinstall
   (machine-configuration-omarchy-main `docs/plans/2026-10-08-laptop-omarchy-migration.md`). Before
   its first login, on omarchy-main and the basement: `ssh-keygen -R legion-laptop` (the Mint host
   key is still in `known_hosts`), then pin the new fingerprint read at the laptop's console
   (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`). Add `Host omarchy-legion-laptop` + `Match host`
   blocks on both, and the laptop's own blocks for the other two.
5. **Retire the old keys** once all six directions and `basement-root` work:
   - every machine's `authorized_keys`, and root's on the basement, becomes exactly the list;
   - delete the old resident credentials with `ykman fido credentials delete`; `ykman` shows them
     by application, `ssh:` (the old `omarchy-main-yk1/-yk2`, whose names are only `.pub` comments)
     and `ssh:tower`;
   - delete their key files (`~/.ssh/id_ed25519_sk_yk1`, `_yk2` here, the laptop's old ones went
     with the wipe), and their old lines in `~/.ssh/yubikey-aaguids`;
   - delete the old tower's `omarchy-main-setup` key pair.

Each sshd change: `sshd -t`, then reload (open sessions survive), with a local console kept open.
omarchy-main can always be rolled back at its console with `install-ssh.sh --rollback`.

## Done when

- All six directions log in with PIN + touch, on either YubiKey; `basement-root` works from
  omarchy-main only.
- On each machine, with multiplexing off so an open session doesn't hide a failure:
  `ssh -o ControlPath=none -o PubkeyAuthentication=no ntw@<it>` is refused, and so is a login with
  a throwaway plain key (`ssh-keygen -t ed25519 -f <scratch>/plain`, offered with
  `-o ControlPath=none -o IdentitiesOnly=yes -i`). Port 22 is closed from the LAN.
- Each YubiKey holds one SSH credential, `ssh:ntw` (`ykman fido credentials list`).

## Out of scope

`sudo`/`pkexec` over SSH: [remote privilege architecture](../docs/_archive/retired-privilege-20261201/architecture/remote-privilege.md).
