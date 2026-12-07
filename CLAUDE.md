---
Kind: process
Status: active
Last verified: 2026-11-30
---

# omarchy-auth-prompts

Load the `security-keys` skill (`skills/security-keys/SKILL.md`) before touching anything here:
it holds the rules that keep a pending authentication from breaking. Short version: never run a
libfido2 tool (`ykman`, `fido2-*`, `ssh`, `ssh-keygen -K`) while a `pkexec` may be waiting; edit
only *options* in `/etc/pam.d/*` casually, never control fields; `sudo` stays untouched as the
way back.

- No dev container: this is QML, shell and Python run on the host. `just ci` is the required local gate before committing. It runs formatting, lint,
  types, all test suites, strict docs checks and advisory sprawl without updating its baseline. Runtime Python is `/usr/bin/python3`,
  stdlib only; never call helpers through a bare `python3` (mise shims come first on `PATH`).
- Work in a git worktree; the live machine changes only through `install.py install` (a release
  under `~/.local/share/omarchy-auth-prompts/`; `install.py uninstall` restores what it replaced).
  Tests run in test mode (`just test`).
- Both towers install from here. Changes to a `keepLoaded` shell plugin need
  `omarchy-restart-shell`, with no `pkexec` in flight (the polkit agent restarts too).
- Machine-specific state (what is installed where, PAM files as installed) goes in each host's
  private `machine-configuration-<host>` repository (`yubikey/<host>.md`).

Read [AGENT-PRACTICE-DOCS.md](AGENT-PRACTICE-DOCS.md) for repository documentation retrieval and checks.
