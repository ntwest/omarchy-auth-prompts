---
kind: archive
status: retired
created_at: "2026-11-18T17:18:22Z"
owner: "ntw"
branch: "master"
scope: "touch-only-root-approval"
worktree: "/mnt/work/projects/omarchy-auth-prompts"
base_commit: "22e230972b562990e7aa57ac984a36cbf24dad5e"
handoff_reason: "user_requested"
host: "grok"
created: "2026-11-18"
last_verified: "2026-11-19"
---

# Remote root approval has no touch-only setting

> **Retired — superseded by `docs/handoff/2026-11-19-030638-touch-approval-proof-cx-yolo.md`.**

## Goal

Record the 2026-11-18 diagnosis and stop. The owner asked for touch-only SSH
from main, Legion, and Asus to main, Legion, Asus, and basement, using any of
the three YubiKeys, and for touch-only approval of root commands through the
privilege tool. Ordinary SSH and local pkexec already work that way. Remote
root approval has no setting that drops the PIN.

The owner has not asked this session to change the signer, the verifier, or
the enrolled keys. Read the finding, tell the owner, and wait.

## Done

- Compared the touch-only SSH snapshots with the live files on 2026-11-18.
  Main and Asus match. Basement's authorized keys match the working-tree
  snapshot, including its uncommitted restricted line. Basement is a target
  only. Its client config names backup hosts and has no touch identity files.
- Confirmed Legion was offline, with no SSH control socket. Its saved touch-only
  config already names the three touch identity files toward the requested
  hosts. The live Legion files were not read.
- Read local polkit and sudo PAM on main, Asus, and basement. Each pam_u2f
  line uses cue and the machine authfile, and none includes `pinverification=1`.
  Main's `auth-turn pam-settings` reported pin off, with pin-off already
  applied. `~/.config/omarchy/shell.toml` has a `[polkit]` table and no
  `security-key-pin` key. Unset leaves the PAM file as it is.
- Read `privilege/crypto/approval-helper.c`. Approval application is `ssh:ntw`.
  Verification accepts an approval signature only when both user presence and
  user verification are set. Signing an approval sets both flags. The public
  enrollment on main maps each host to the three PIN identity files
  `~/.ssh/id_ed25519_sk_ntw_0406`, `~/.ssh/id_ed25519_sk_ntw_0407`, and
  `~/.ssh/id_ed25519_sk_ntw_0408`.
- Confirmed the installed user launcher still reads release `1343a9f` from
  `~/.local/share/omarchy-auth-prompts/current`. Checkout `HEAD` is `22e2309`,
  which contains that release as an ancestor and is 47 commits ahead of
  `origin/master`. That source was not installed.
- Recorded one successful main-to-basement remote root approval on 2026-11-18
  at 06:53 EST. Basement's policy generation stayed 2. Several earlier
  main-to-Asus checks returned unknown, exit 69, and were not replayed.

## Not yet done

No configuration file was changed for this request. Legion's live SSH and PAM
were not checked. Remote root approval still requires a PIN and a touch on an
enrolled `ssh:ntw` key.

The checkout is dirty with unrelated work. Leave these paths out of any
handoff commit and do not revert them:

- `docs/architecture.md`
- `docs/architecture/local-authentication.md`
- `docs/architecture/ordinary-ssh.md`
- `docs/architecture/remote-privilege.md`
- `docs/architecture/seat-signing.md`
- `plans/README.md`
- `docs/diagrams/`
- `plans/2026-11-18-leftover-tracks.md`
- `ssh/touch-only/omarchy-basement/authorized_keys`
- `ssh/touch-only/omarchy-legion-laptop/config`
- `ssh/touch-only/omarchy-main/config`

The architecture edits add pointers to the new diagram set. The plan index
points at the untracked 18 November replan. The SSH edits switch two client
configs to an include and add one restricted line on basement. The replan
mentions touch-only, PIN-once-per-boot, and PIN-every-time as writing tracks.
It does not authorize enrollment, PAM edits, installation, reboot, or boot code.

Two other active handoffs remain in other worktrees and other scopes:
`unified-ssh-touch` and `seat-key-choice`. Leave them active.

## Failed approaches

Treating enrollment as the PIN switch fails. Its route entries choose which of
the three PIN identity files to offer. They do not choose whether user
verification is required.

Pointing that enrollment at the touch-only `ssh:ntw-touch` credentials would
make remote approval fail. Those credentials use another application and do
not set user verification. The verifier requires both.

`[polkit] security-key-pin` in `~/.config/omarchy/shell.toml` changes local
polkit PAM only. `required` adds `pinverification=1`. `off` removes it. Main,
Asus, and basement are already off in the PAM files. Setting the key on main
is unnecessary, and the pin-off action can refuse when an authfile credential
itself requires a PIN.

Installing checkout `22e2309` was considered and not done. The owner asked for
local configuration. The installed user release remains `1343a9f`.

## Key decisions

Ordinary `ssh ntw@target` keeps using the touch-only identity files
`~/.ssh/id_ed25519_sk_ntw_touch_0406`, `~/.ssh/id_ed25519_sk_ntw_touch_0407`,
and `~/.ssh/id_ed25519_sk_ntw_touch_0408`. A root approval on that connection
still uses the enrolled PIN key. `OMARCHY_PRIVILEGE_SSH_KEY` names the launcher
label and defaults to 0407. The root signing identity stays the enrolled key.

Local pkexec stays touch-only. Do not add `security-key-pin` just to record
the current PAM state.

Remote root approval stays PIN plus touch until the owner explicitly asks for
a signer, verifier, and enrollment change, followed by an install on each
machine. Root SSH login is a separate control. Main refuses it. This request
did not ask to open it.

Cancelled unknown remote approvals stay cancelled. A fresh check needs a new
harmless command and a spoken approval label. A multiplexed SSH session does
not prove a fresh login.

## Current state

Checked 2026-11-18 from the machine-configuration session. No privilege
operation was replayed and no new FIDO prompt was started.

Touch-only ntw SSH is in the snapshots under `ssh/touch-only/`. The installer
`ssh/install_touch_ssh.py` restores user files only. It does not change root
files, restart sshd, or rebuild a lost non-resident handle. The historical
PIN authorized-keys list must not replace the touch-only ntw list.

Main's sshd policy still refuses root login, allows only ntw, and uses public
key authentication. The live drop-in matches the repo copy. Basement and the
SFTP drop-ins are separate accounts.

Public enrollment on main is version 3, policy generation 4, local machine
main. Machines are main, Legion, Asus, and basement. Main, Legion, and Asus
are approval seats. Basement is a target only. Key choice is off. The same
read recorded policy generations Legion 3, basement 2, and Asus 2.

Main's polkit stack is the optional auth-turn PAM helper, then sufficient
pam_u2f with cue and `/etc/fido2/fido2`, then required pam_unix. Asus uses cue
without the waiter in the printed head. Basement uses an optional wait helper,
then cue, then pam_unix. Asus keeps a password fallback on its direct pam_u2f
entries.

The spec keeps approval credentials resident, verify-required, and credProtect
level 3. U2F-only keys are never used for root approval. Seat signing holds
one PIN and tries each listed handle on the one plugged key.

Worktrees to leave alone include
`/mnt/workspace/workspaces/omarchy-auth-prompts` on `m4-boot-unlock`,
`/mnt/work/worktrees/omarchy-auth-prompts/auth-plugin-spec`,
`/mnt/work/worktrees/omarchy-auth-prompts/unify-ordinary-ssh-touch`,
`/mnt/work/worktrees/omarchy-auth-prompts/unlock-ux-plan`, and
`/mnt/work/worktrees/omarchy-auth-prompts/seat-key-choice`.

## Pointers

- `privilege/crypto/approval-helper.c`
- `lib/pam_edit.py`
- `lib/system_checks.py`
- `lib/auth_apply.py`
- `ssh/install_touch_ssh.py`
- `ssh/touch-only/omarchy-main/config`
- `ssh/touch-only/omarchy-asus-l203m/config`
- `ssh/touch-only/omarchy-legion-laptop/config`
- `ssh/touch-only/omarchy-basement/authorized_keys`
- `docs/architecture/ordinary-ssh.md`
- `docs/architecture/local-authentication.md`
- `docs/architecture/remote-privilege.md`
- `docs/specs/2026-11-14-vendor-neutral-key-identification-design.md`
- `docs/context/current-state.md`
- `skills/security-keys/SKILL.md`

## Resume steps

1. Use this checkout, `/mnt/work/projects/omarchy-auth-prompts`, on `master`.
   Read this handoff and the dirty diff before editing anything.
2. Tell the owner the finding: touch-only ntw SSH and local pkexec are already
   in place on the machines that were live; Legion was offline; remote root
   approval has no touch-only setting.
3. Wait for an explicit owner request before changing `approval-helper.c`,
   enrollment, PAM, SSH config, or the installed release. The 18 November
   replan does not grant that request.
4. If the owner asks for the code change, design the signer, verifier, and
   enrollment together. Keep approval on one application and one verification
   policy. Build a proof before adding new gates. Do not install, push, or
   reload sshd until the owner asks.
5. If the owner asks for a live Legion check, confirm the machine is online
   first. Use a fresh SSH connection with `ControlMaster=no`, `ControlPath=none`,
   `IdentityAgent=none`, and `IdentitiesOnly=yes`. Announce each touch.
6. Keep unknown remote approvals retired. Do not replay them. A new check uses
   a new harmless command.
7. Write a shared knowledge fact only after a live change. Use writer
   `agent:grok`. Update the existing facts for the third key, the touch
   credentials, the installed release, and basement remote approval.

## Setup & warnings

Run root commands as `pkexec-queued`. Say that the password dialog is about to
appear. A pkexec started from a Herdr SSH-descended agent finds no graphical
agent and exits 127. Use `systemd-run --user --wait --pipe` to reach the
desktop session.

Do not start a FIDO operation while a pkexec dialog is waiting. Check
`auth-turn list` and `pgrep -x pkexec` first.

Test GUI changes in `gui-sandbox`. Keep a local console open during any sshd
change, run `sshd -t` before a reload, and keep directory mode 700 and file
mode 600.

Do not search from `/` across mounts. Do not reboot, prune backups, or send
personal identifiers to an external API.

This handoff commit may stage only `docs/handoff/` and `docs/_archive/handoff/`.
Do not push unless the receiving session pulls. Pickup from this same tree can
see the file before a push.
