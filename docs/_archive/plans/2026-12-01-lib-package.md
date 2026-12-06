---
kind: plan
status: implemented
owner: ntw
created: 2026-12-01
last_verified: 2026-12-05
---

# Make lib/ a package so its module boundaries are checked

> **Implemented and archived 2026-12-05.** The package layout and import rules are described in [local authentication](../../architecture/local-authentication.md#the-code-follows-module-charters). Release `323aa3d` with the package runs on all four machines.

**Approved by the owner on 1 December 2026.** The sprawl charters split `lib/` into
five jobs on 1 December, and the imports already flow one way. Nothing enforces that direction,
because the 33 files are loose modules on `sys.path` and sprawl reads no import graph for them. This
plan turns the user-side modules into one package with a subpackage per charter, keeps the five
root-installed modules exactly where they are, and adds `may_import` rules so a wrong-way import
fails the check. It ships as a user release only: no root reinstall, no PAM edit.

## Agent Index

- Read when: deciding whether and how to package `lib/`, or why sprawl reports
  `graph-coverage: 42 Python files not in any package`.
- Evidence: `agent-practice-sprawl.toml` charters (commit `62e0b58`), `lib/system_apply.py`
  `FILES`, the launchers in `bin/`, `tests/conftest.py`, and the import scan in the
  [module picture](../diagrams/system/component-lib.svg).
- Remaining work: every step below.
- Boundary: no install, no pkexec, no change to `/usr/local/lib/omarchy-auth-prompts`.

## Why the root half can stay put

The root install copies five Python files flat into `/usr/local/lib/omarchy-auth-prompts/lib/`:
`pam_waiter.py`, `pam_edit.py`, `system_apply.py`, `auth_apply.py` and `fido_locks.py`. They import
only each other and the standard library: `pam_waiter.py` imports `fido_locks`, `pam_edit.py`
imports `pam_waiter`, and the two apply programs import `pam_edit`. The emergency
way out, `python3 -I /usr/local/lib/omarchy-auth-prompts/lib/system_apply.py uninstall`, depends on
that flat layout. So the four that already live in `lib/` stay there as loose files, and
`fido_locks.py` stays in `polkit-dialog/`. All five keep their import names and their
sources, and `system_apply.FILES` does not change. The three root launchers keep their
`sys.path` too, so all eight installed root files are byte-identical to what a release carries:
a user release needs no root reinstall and causes no `--system --check` drift.

**Why `root/` was dropped (2 December).** The first draft moved the five modules to `root/` and
changed only the release-side paths in `FILES`. But `FILES` lives in `system_apply.py`, which is
itself installed, and the launchers name the folders they search. Four of the eight installed files
would then differ from a release: `install.py install --system --check` would report drift, and
an installed `system_apply.py` that still looks for `lib/pam_waiter.py` refuses a release that
moved it. Keeping the folder name `lib/` avoids both, and the byte-identity test covers all eight.

## Target layout

| Folder | Charter | Files today |
| --- | --- | --- |
| `lib/` (loose, flat) | root-installed waiter and PAM editing | pam_waiter, pam_edit, system_apply, auth_apply (`fido_locks` stays in `polkit-dialog/`) |
| `authprompts/base/` | lib-base | settings, procs, textutil, events, diagnostics, requester, names |
| `authprompts/turns/` | lib-turns | turns, notices, agent_context, keys, keywatch, keyuse, busy, ssh_args, wrong_pin, waiting |
| `authprompts/ssh/` | lib-ssh | gate, watchdog, askpass, sshkey |
| `authprompts/polkit/` | lib-polkit | polkit_session, key_recovery, system_checks |
| `authprompts/cli/` | lib-cli | auth_turn_cli |
| `authprompts/install/` | install | the modules split out of install.py |

`notices.py` moved from `base` to `turns`: it words turns, and sprawl counts its `TYPE_CHECKING`
import of `turns`, so `base` could not import nothing internal.

Each charter gets `may_import`: `cli` may import every other subpackage; `ssh` and `polkit`
may import `turns` and `base`; `turns` may import `base`; `base` imports nothing internal. The
loose `lib/` modules are not checked, which is how `turns` reaches `pam_waiter` today.

## Steps

1. Move the files with `git mv` so history follows them, and rewrite imports to
   `from authprompts.turns import turns` style. One commit, no behaviour change.
2. The user launchers put the release root, `lib/` and `polkit-dialog/` on `sys.path`; the root
   launchers do not change. `tests/conftest.py` does the same. `install.py` keeps working from a checkout.
3. `RELEASE_FILES` lists the new paths; the import-trace test in `tests/test_install.py` keeps it
   honest. `system_apply.FILES` does not change.
4. Add `[graph] loose = ["lib/*.py", "polkit-dialog/*.py", "tools/*.py", ...]` for the scripts that
   are meant to stay loose, `may_import` on each charter, and run
   `agent-practice-sprawl rules generate`. Check that sprawl now fails a planted wrong-way import,
   then remove the plant.
5. `make gate`, `make test`, `agent-practice-sprawl check --strict`. Install in a test home with
   `install.py build` and inspect the release tree.
6. Owner-approved rollout like 5b8b864: main first, then Legion, Asus, basement, with a labelled
   `pkexec-queued` check on each. Upgrading from a flat-`lib/` release and rolling back to one must
   both work; add that to the installer test matrix first.

## Risks

- A missed import shows up only at runtime in a path tests do not cover. The import-trace test and
  running every launcher's `--version` or `self-test` in the release tree cover the entry points.
- A rollback to a flat release must not leave a package-layout launcher behind. The installer
  already swaps whole releases; step 6's matrix proves it.

## Complexity budget

| Item | Budget | Planned | Over by | Reason |
|---|---|---|---|---|
| New modules or packages | 3 | 7 | 4 | one package plus a subpackage per existing charter; moves files, adds no code |
| New external services or daemons | 0 | 0 | 0 | |
| New protocols or wire formats | 0 | 0 | 0 | |
| New abstraction layers or wrappers around a framework | 0 | 0 | 0 | |
| New lines, estimated | unset | 80 | 0 | |

The owner answered "yes" to "Make lib/ a real package as proposed?".

Owner approved over-budget items: 2026-12-01: "yes"

## Library search

not needed: this moves existing modules into a package and changes import paths only
