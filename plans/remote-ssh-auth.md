# Security: authenticating `sudo` and `pkexec` over SSH

Status: **research only**, 2026-09-16. Nothing installed, no PAM file changed. "Checked" means read
on the tower (read-only) or in the cited source; "not verified" means not run. Follows the SSH part
of [security-locked-and-remote.md](security-locked-and-remote.md), whose plan only skips pam_u2f for
remote sessions.

## Problem

Over SSH, `sudo` and `pkexec` run pam_u2f against the keys plugged into the tower: up to ~29 s per
plugged-in registered key, then the password; and anyone at the tower can approve by touching the
blinking key (pam-u2f [#384](https://github.com/Yubico/pam-u2f/issues/384)). The question here is
what should take pam_u2f's place for remote requests.

## Facts that constrain every option (checked)

| Fact | Source |
|---|---|
| Versions: openssh 10.5p1, sudo 1.9.17p2, pam 1.7.2, polkit 127, pam-u2f 1.4.0, libfido2 1.17.0, systemd 261 | `pacman -Q`, 2026-09-16 |
| `sudo` does not pass the SSH client as `PAM_RHOST`: with `pam_rhost` on it sets the *local* host name, so `pam_succeed_if rhost` cannot tell SSH from local | sudo `plugins/sudoers/auth/pam.c`; #384 comments (2026-06-15) |
| `polkit-agent-helper-1` runs as a socket-activated system service and sets only `PAM_RUSER`. Its unit has `PrivateNetwork=yes`, `PrivateTmp=yes`, `ProtectSystem=strict`; pam-u2f's drop-in only reopens `char-hidraw` and home (read-only). PAM in `polkit-1` cannot see the caller's session, environment, `/tmp`, the network, or write under `/etc` | `/usr/lib/systemd/system/polkit-agent-helper@.service` (+ `.d/pam-u2f.conf`); polkit 127 `polkitagenthelper-pam.c` |
| A local terminal on the tower is not in a logind session by PID: its shell is in `user@1000.service/app.slice/…scope`, `GetSessionByPID` fails, `ps -o lsession` prints `-` | read-only `busctl`/`ps` on the tower |
| An SSH login gets its own session; `sd_session_is_remote()` is true when "its remote host is known" | `man sd_session_is_remote`; SSH side **not verified** (no SSH login run today) |
| `system-auth` rate-limits only `pam_unix` failures (`pam_faillock deny=10 unlock_time=120`). A `sufficient` module placed above it is not rate-limited | `/etc/pam.d/system-auth` |
| Yubico lists the **Yubico PAM module** (pam_yubico) end-of-life since 2020-03-12, alternative pam-u2f; yubico-c-client EOL 2022, yubikey-val EOL 2022. The GitHub repo was archived 2025-02-20; last release 2.27 (2021). Arch still ships `yubico-pam 2.27-4` in extra | [Yubico EOL list](https://www.yubico.com/support/terms-conditions/yubico-end-of-life-policy/eol-products/?project=yubico-pam), [repo](https://github.com/Yubico/yubico-pam) |
| Laptop: Linux Mint 22.3 (Ubuntu 24.04), so OpenSSH 9.6p1 is expected; `IdentityAgent none` because gnome-keyring cannot sign with sk handles | laptop repo `README.md`, `ssh/README.md`; OpenSSH version **not verified** |

## Option 1: a one-time code typed into the SSH terminal

### 1a. Yubico OTP (laptop key types it) + pam_yubico

**How:** turn Yubico OTP back on for the laptop key; at the `sudo` prompt, touch it and it types a
44-character OTP into the SSH terminal. pam_yubico `mode=client` sends it to a validation server
(YubiCloud: needs an API `id`/`key` from upgrade.yubico.com and network access at every `sudo`; or
your own server via `urllist`, and yubikey-val/KSM are EOL). `mode=challenge-response` is offline
but the module talks HMAC-SHA1 to a key **plugged into the tower**, so it does not help remotely.

**Security:** someone at the tower cannot type into the remote terminal, so they cannot answer.
Costs: re-enables the exact failure that got OTP turned off (a stray touch types a code into
whatever has focus; a long-press slot 2 only makes it less likely); a leaked OTP stays valid until
a newer OTP from that key is validated, so a code pasted into a chat plus a shell as `ntw` is root;
YubiCloud sees every `sudo`; the module and its client library are EOL. Polkit: no network in the
helper. **Effort:** M. **Not recommended.**

### 1b. OATH TOTP with touch (YubiKey OATH applet) + pam_oath

**How:** `pam_oath.so` from `oath-toolkit 2.6.14-4` (extra) checks a TOTP against a root-only
usersfile (`HOTP/T30/8 ntw - <hex secret>`). The secret goes onto each YubiKey's **OATH applet**
with `ykman oath accounts add --touch --digits 8 --oath-type totp` (ykman 5.9.1 also has
`--generate` and `-O` to write a PSKC copy for the tower). The user runs
`ykman oath accounts code tower` on the laptop (or Yubico Authenticator), touches, and types the
8 digits at the prompt.

**Stray touches:** the OATH applet works over CCID and never types, so a touch without a request
does nothing. (An OATH-HOTP credential in an *OTP slot*, `ykman otp hotp`, would type like Yubico
OTP; avoid that.) OTP stays off.

**Security:** someone at the tower cannot produce a code without the laptop key. pam_oath refuses a
replayed TOTP (liboath `OATH_REPLAYED_OTP`: a code at or before the last used one) and rewrites the
usersfile after each success (`usersfile.c`). Weaker than FIDO: a code is phishable and relayable
for ~30 s by anything that can show a fake prompt; the secret sits in a file on the tower (and in
any backup of `/etc`); 6-8 digits are guessable if not rate-limited, so `pam_faillock` must wrap
it (see the stack below). Polkit: `ProtectSystem=strict` makes the usersfile rewrite fail unless a
drop-in adds `ReadWritePaths=` (inferred from the unit, **not verified**).
**Laptop needs:** `yubikey-manager` and `pcscd` (Ubuntu packages, **not verified** installed).
**Effort:** S-M. Similar: `libpam-google-authenticator 1.11-1` (extra), no advantage here.

## Option 2: use the laptop's FIDO2 key over SSH

### 2a. pam_u2f `manual` mode (no new packages)

**How:** `man pam_u2f`: `manual` prints challenges and reads responses from standard input,
"useful for … SSH sessions without FIDO support". In 1.4.0 (`util.c`,
`do_manual_authentication`) it prints, per credential in the authfile, three lines (client-data
hash, origin `pam://office-tower-omarchy`, key handle), then reads four lines per response. Those
are exactly `fido2-assert -G`'s input and output (`man fido2-assert`). On the laptop:
`fido2-assert -G -p -i challenge.txt /dev/hidrawN`, touch, paste the 4 output lines back.

**Security:** pam_u2f verifies the signature against the registered public key with libfido2
`fido_assert_verify`, which checks the user-presence flag when the credential line has
`+presence` (pamu2fcfg's default; `/etc/fido2/fido2` is root-only and was not read). The challenge
is random per request and is the one shown in the user's own terminal, so another process cannot
get a touch approved for a different request unless it controls that terminal. Nothing at the tower
blinks. **Costs:** clumsy copy-paste (could be wrapped by a laptop script and the clipboard, not
written); a failed or garbage `Response #1` ends the attempt, so a remote authfile should list only
the key used remotely (untested); `fido2-tools` on the laptop (**not verified**). **Effort:** S to
try, M to make pleasant. Works for `sudo`; for polkit see section 3.

### 2b. Agent forwarding + pam_rssh (touch on the laptop)

**How:** `ssh -A` forwards the laptop's OpenSSH `ssh-agent`; the PAM module asks the agent to sign
a random 32-byte challenge and verifies it against a root-owned authorized-keys file.

| Module | sk keys | Maintenance | Arch |
|---|---|---|---|
| [pam_rssh](https://github.com/z4yx/pam_rssh) (Rust) | ED25519-SK and ECDSA-SK listed; verification rebuilds the FIDO message (`src/sign_verify.rs`) | active: v1.2.1 2026-06-13, v1.2.2-rc2 2026-08-28 | AUR `pam_rssh 1.2.1-1`, 6 votes, installs `pam_rssh.so` |
| [pam_ssh_agent_auth](https://github.com/jbeverly/pam_ssh_agent_auth) (C, old OpenSSH copy) | **no**: [#23](https://github.com/jbeverly/pam_ssh_agent_auth/issues/23) open since 2020 | last push 2023; author: "not had time" | AUR 0.10.4-5 |
| [pam-ssh-agent](https://github.com/nresare/pam-ssh-agent) (Rust) | upstream yes, but the AUR build uses `--all-features`, which breaks sk keys ([#105](https://github.com/nresare/pam-ssh-agent/issues/105), open) | active: 0.9.7 2026-06 | AUR 0.9.7-1 |

**What the user does:** on the laptop, run a separate OpenSSH `ssh-agent` (gnome-keyring cannot
sign sk keys), `ssh-add` only a **dedicated** resident key such as `ssh:tower-sudo`, forward only
that agent to the tower (`ForwardAgent` accepts a socket path, `man ssh_config`). On `sudo`: the
laptop key blinks, touch it; with `verify-required`, the agent asks the PIN through `SSH_ASKPASS`
(`ssh-agent.c`, `process_sign_request2`). Without an askpass program the agent fails at once with a
misleading "incorrect passphrase" (pam_rssh [#36](https://github.com/z4yx/pam_rssh/issues/36),
[#12](https://github.com/z4yx/pam_rssh/issues/12)).

**Security:** at the tower nothing blinks, and a person there cannot answer. While the session is
open, root on the tower, or any process as `ntw` that finds the socket, can ask the agent for
signatures (`man ssh_config`, ForwardAgent). Each needs a touch on the laptop (plus PIN with
`verify-required`), but the touch does not say what is being approved, so a request raced against
the user's own `sudo` could win. A dedicated key that is in no `authorized_keys` limits that to
`sudo` on the tower. Agent destination constraints (`ssh-add -h`) cannot be used: the agent refuses
to sign anything that is not an SSH userauth request for a constrained key (`ssh-agent.c`, "refusing
use of destination-constrained key to sign an unidentified signature"; pam_ssh_agent_auth #44).
pam_rssh does not check the UP/UV flags itself; it relies on the key and the laptop agent. The keys
file must be root-owned (pam_rssh README "Security Notice"). Requires
`Defaults env_keep += "SSH_AUTH_SOCK"`, so the user chooses which socket PAM talks to.
Polkit: impossible, the helper has no `SSH_AUTH_SOCK` and a private `/tmp`.
**Effort:** M (AUR build of a PAM module, laptop agent and askpass setup, a new resident key on
each YubiKey).

### 2c. Forward the key itself

`ssh -R` forwards TCP and Unix sockets, not HID devices, and no maintained CTAPHID-over-SSH proxy
turned up (brief search, not exhaustive). The only generic route is USB/IP (`usbip 7.2.3-1`, extra):
the laptop exports the whole YubiKey (FIDO and CCID) and the tower attaches it, after which pam_u2f
works unchanged with a remote-only authfile. Impractical: attaching needs root on the tower, which
is the thing being asked for; root on the laptop to bind; the key is gone from the laptop while
attached; port 3240 must be limited to `tailscale0`; the tower's own keys still blink unless the
authfile excludes them. **Not recommended.**

### 2d. For comparison: `ssh root@tower` with its own sk key

OpenSSH itself enforces touch and `verify-required`, no forwarding, no new packages. It gives a root
shell instead of per-command `sudo` logs and loosens `10-key-only.conf` (`PermitRootLogin`,
`AllowUsers`). Mentioned only because upstream OpenSSH developers suggest it over sudo-via-agent
([openssh-unix-dev, 2020-07](https://lists.mindrot.org/pipermail/openssh-unix-dev/2020-July/038672.html)).

## 3. Combining with remote detection, and pkexec

**sudo (all options).** A root-owned helper, run by pam_exec, exits 0 only when `sudo`'s caller is
in a logind session with `Remote=yes`. pam_exec runs it with the user's real UID and exports PAM
items (`man pam_exec`), so it must set its own `PATH`. Sketch, not tested:

    #!/bin/sh
    # /usr/local/lib/pam-caller-is-remote: exit 0 only for a remote logind session
    PATH=/usr/bin
    sid=$(ps -o lsession= -p "$PPID" | tr -d ' ')     # PPID is sudo
    [ -n "$sid" ] && [ "$sid" != - ] || exit 1         # no session: treat as local
    [ "$(loginctl show-session "$sid" -p Remote --value)" = yes ]

    # /etc/pam.d/sudo (sketch; "N" skips the next N lines, pam.conf(5))
    auth [success=ignore default=2]                     pam_exec.so quiet quiet_log /usr/local/lib/pam-caller-is-remote
    auth required                                       pam_faillock.so preauth silent deny=10 unlock_time=120
    auth [success=done new_authtok_reqd=done default=1] <remote module: pam_rssh / pam_u2f manual / pam_oath>
    auth sufficient                                     pam_u2f.so cue authfile=/etc/fido2/fido2
    auth include                                        system-auth

Local (helper exits non-zero, or breaks): skip to pam_u2f, as today. Remote: faillock check, the
remote module; on failure skip pam_u2f and fall to the password, whose failures `system-auth`
counts, so a TOTP guess costs a counted password failure too. Edge cases: `tmux` started over SSH
and attached at the desk stays remote (safe, less convenient); a remote user who escapes the session (`systemd-run --user`) is treated as local and
gets pam_u2f, which is no worse than today, since any process as `ntw` can already make the tower's
key blink. With `system-auth` below, a password still works remotely: remote stays "key or
password" unless the fallback is removed.

**pkexec.** Over SSH `pkexec` registers its own textual agent (`man pkexec`), which can show PAM
text and prompts, but PAM inside the helper cannot tell a remote request from a local one (facts
table), so no remote method can be selected there. Proposal: a polkit rule refusing requests from
remote sessions, and `sudo` over SSH. `subject.local` is not usable alone: it is false for any
subject without a seat, which may include udiskie and other user-service processes. Sketch, not
tested (whether `polkit.spawn` works inside polkitd's sandbox is **not verified**):

    // /etc/polkit-1/rules.d/10-refuse-remote.rules
    polkit.addRule(function(action, subject) {
        if (subject.session == "") return polkit.Result.NOT_HANDLED;
        var r = polkit.spawn(["/usr/bin/loginctl", "show-session", subject.session, "-p", "Remote", "--value"]);
        if (r.trim() == "yes") { polkit.log("refused remote " + action.id); return polkit.Result.NO; }
        return polkit.Result.NOT_HANDLED;
    });

**Tests (all, root needed, plan first):** root shell open and PAM files copied aside; from the
laptop over Tailscale: `sudo -v` with the remote method, with it failing, with the tower's key
plugged in (must not blink); at the desk: `sudo -v` in a terminal (pam_u2f), pkexec through the
dialog, udiskie mounting a USB stick; over SSH: `pkexec true` refused, `systemctl restart` via
polkit refused; journal shows which module decided.

## Recommendation

Polkit is the same for every row: refuse remote requests with the rule above.

| Option | Can someone at the tower approve? | Stray touch types? | Tower packages | Laptop setup | Effort | Verdict |
|---|---|---|---|---|---|---|
| Skip pam_u2f remotely, password (current plan) | no | no | none | none | S | do first: every option needs it |
| 1a Yubico OTP + pam_yubico | no | **yes** | extra, EOL module | re-enable OTP | M | no |
| 1b TOTP with touch + pam_oath | no | no | extra | ykman, pcscd | S-M | fallback if forwarding is unwanted |
| 2a pam_u2f `manual` | no | no | none (installed) | fido2-tools | S (M to polish) | try first: cheap, real FIDO check |
| 2b agent + pam_rssh | no; but root on the tower can request touches | no | AUR | agent, askpass, new key | M | daily use if forwarding is acceptable |
| 2c USB/IP | only if the authfile lists the tower's keys | no | extra | root, usbip | L | no |

Suggested order: (1) remote detection, skip pam_u2f, refuse remote pkexec; (2) try 2a from the
laptop; (3) if copy-paste is too clumsy, 2b with a dedicated `ssh:tower-sudo` key on both
YubiKeys, else 1b.

## Questions for the user

1. Is agent forwarding to the tower acceptable, given that root on the tower can request touches
   while you are connected?
2. Remote `sudo`: keep the password as a fallback (key *or* password), or key only (two keys
   registered, no password over SSH)?
3. Is refusing `pkexec` over SSH (use `sudo` there) fine?
4. PIN for remote approvals (`verify-required` / 8-digit TOTP with touch), or touch only?
5. Is an AUR PAM module (pam_rssh, built from source) acceptable in the root auth path?
