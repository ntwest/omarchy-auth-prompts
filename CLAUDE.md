# omarchy-auth-prompts

Load the `security-keys` skill (`skills/security-keys/SKILL.md`) before touching anything here:
it holds the rules that keep a pending authentication from breaking. Short version: never run a
libfido2 tool (`ykman`, `fido2-*`, `ssh`, `ssh-keygen -K`) while a `pkexec` may be waiting; edit
only *options* in `/etc/pam.d/*` casually, never control fields; `sudo` stays untouched as the
way back.

- No dev container: this is QML, shell and Python run on the host. `make gate` (strict ruff +
  basedpyright) and `make test` must pass before committing. Runtime Python is `/usr/bin/python3`,
  stdlib only; never call helpers through a bare `python3` (mise shims come first on `PATH`).
- After changing anything in `polkit-dialog/`, copy it to `~/.config/omarchy/plugins/ntw.polkit/`
  (a copy, not a symlink) and restart the shell with no `pkexec` in flight.
- Both towers install from here. Changes to a `keepLoaded` shell plugin need
  `omarchy-restart-shell`, with no `pkexec` in flight (the polkit agent restarts too).
- Machine-specific state (what is installed where, PAM files as installed) goes in
  `machines/<host>.md`.
