# Handoff: polkit dialog must re-begin when `polkitAgent.flow` changes

For a separate coding agent. Written 2026-10-06 on omarchy-main.

## HARD LIMITS (read first)

- Load `skills/security-keys/SKILL.md` before anything that authenticates. Never run a libfido2
  tool (`ykman`, `fido2-*`, `ssh` with a security key) while a `pkexec` may be waiting.
- Do not run `pkexec`, `omarchy-restart-shell`, or install the dialog without the user present
  and agreeing. The polkit agent lives in the running shell; restarting it with a request pending
  loses the request.
- Do not touch the Quickshell package or `/mnt/work/projects/quickshell*`. That fix is
  done (see below); this handoff is the dialog's own guard.
- No dev container.

## Why

On a patched Quickshell build (2026-10-06), when request FIRST finished and the queued SECOND
started, the shell emitted `authenticationRequestStarted` while `polkitAgent.flow` still returned
FIRST; `flowChanged` (to SECOND) came 1 ms later. The dialog runs `beginFlow` only on
`authenticationRequestStarted`, and does not react to `flowChanged`, so for ~0.6 s it showed
SECOND's key prompt under FIRST's header ("Authorize running '/usr/bin/echo FIRST'"), until
SECOND's first PAM message re-synced it. A touch in that window approves a request the header
does not name.

Evidence (temporary `console.log` in the installed dialog, ms):

```
95554 beginFlow    flow=FIRST   cur=FIRST
95555 flowChanged  flow=SECOND  cur=FIRST
96138 supplementary flow=SECOND cur=FIRST   <- syncFromFlow: header becomes SECOND
```

Screenshots of the same run: `quickshell-polkit-queue-upstream-report.md`, "How it was tested".

The shell is fixed (Quickshell branch `polkit-queue-fix`: the next request is activated from the
event loop, so QML now sees `flow` null, then the new flow, then `authenticationRequestStarted`).
The dialog should not depend on that order: the header naming the request a touch approves is
the property that matters, and the next official Quickshell (which replaces the local
`0.3.1-1.4`) may queue differently.

## The task

Work on branch `c1-ssh-turns` (worktree `/mnt/work/projects/omarchy-auth-prompts-c1`):
the installed `~/.config/omarchy/plugins/ntw.polkit/` is byte-identical to that branch's
`polkit-dialog/`. `main` is behind it.

1. In `polkit-dialog/PolkitAgent.qml`, remember the flow object `beginFlow` last ran for. On
   `polkitAgent.flowChanged`, if the new flow is non-null and is not that object, run
   `beginFlow()`. Make `beginFlow` a no-op for a flow it has already begun, so the normal order
   (`flowChanged`, then `authenticationRequestStarted`) runs it once. Clear the remembered flow
   when `isActive` goes false.
   - Re-run `beginFlow`, not only `syncFromFlow`: `beginFlow` also clears the previous request's
     key evidence (`securityKeyCueSeen`, device count, orphan and holder state).
   - Keep comments short and about why, not what.
2. C2 (`docs/superpowers/specs/2026-10-06-c2-key-busy-turns-design.md`) plans one companion per
   cookie started on `authenticationRequestStarted`, "never ended by `flowChanged`". If C2 work
   has landed in the branch you are on, make sure the guard cannot start a second companion for
   the same cookie, and say in the C2 docs that `beginFlow` may now run from `flowChanged`.
3. If there is logic in `PolkitModel.js` to unit-test (for example a pure "should begin" check),
   test it the way the repo tests other model functions. `make gate` and `make test` must pass.

## Test

Live, with the user, in the same session:

- Reproduce on the broken order first. The synchronous-activation Quickshell commit is tagged
  `test/sync-activation` (on master `11ca60b`) in `/mnt/work/projects/quickshell`. Ask
  the user before building or installing it: in a copy of
  `/mnt/work/projects/quickshell-arch` (it builds pinned master plus `000*.patch`), replace
  the patches with `git -C ../quickshell format-patch master..test/sync-activation`, give it a
  test `pkgrel` (e.g. `1.90`), `updpkgsums`, `makepkg`; `pkexec-queued pacman -U`; restart.
- Two overlapping requests with different headers, FIRST approved by password. Put the
  instruction in the command line, so the dialog itself says it (the user approves by habit
  while doing other things):

  ```sh
  timeout -k 5 180 pkexec /usr/bin/echo APPROVE-FIRST-by-password & sleep 2
  timeout -k 5 180 pkexec /usr/bin/echo APPROVE-SECOND & wait
  ```

  For anything that must not be approved, use `DONT-APPROVE` in the command line.

  Record the screen with `grim` in a loop (about 10 fps, `-s 0.5 -t jpeg`). Before the dialog
  fix: the key under FIRST's header for ~0.5 s. After: FIRST's "Checking...", then SECOND's
  header, then the key. Temporary logging is easiest via `polkit-dialog/live-test/instrument.py`
  (it refuses the repo copy); remove it afterwards.
- Then reinstall the fixed Quickshell `0.3.1-1.4`
  (`/mnt/work/projects/quickshell-arch/quickshell-0.3.1-1.4-x86_64.pkg.tar.zst`) and
  repeat once: still correct, and `beginFlow` runs once per request.
- Also check a single request, a wrong password then the right one (same flow: no re-begin), and
  Escape on FIRST with SECOND queued.

After changing `polkit-dialog/`, install it with `install.py` from the worktree, never by hand: since
C1's install the plugin is a release copy recorded in the install manifest, and a hand copy shows
as drift (the next install backs it up and replaces it):
`/usr/bin/python3 -I install.py install --ssh-config --session-env` (it restarts the shell only
when no `pkexec`, polkit helper or askpass prompt is live, else says to restart later).

## Done means

- Guard committed on `c1-ssh-turns`, `make gate` and `make test` pass.
- Live test before/after recorded (times, which header the key appeared under).
- Installed dialog matches the branch; Quickshell `0.3.1-1.4` (the fixed build) installed again.
- A short note appended here: what was done, what was verified, what was not.

## Note (2026-10-06, the C1 session)

- Done: commit `723039a` on `c1-ssh-turns`. `PolkitAgent.qml` remembers `begunFlow`; `beginFlow`
  returns at once unless `PolkitModel.shouldBegin(begunFlow, polkitAgent.flow)` (a non-null flow
  that is not the remembered object); `onFlowChanged` and `onAuthenticationRequestStarted` both call
  it; `isActive` false clears `begunFlow`. A wrong-password restart keeps the same flow object, so
  it does not re-begin. The preview hook's `endPreview()` stays inside `beginFlow`. Model tests for
  `shouldBegin`; `make gate` and `make test` pass.
- C2: the spec now says the companion is started per cookie, not per `beginFlow` call.
- Not done yet: the live test (broken-order build, two overlapping requests recorded with `grim`,
  back to `0.3.1-1.1`). Not installed yet: the user was working on the shell.

## Note (2026-10-06, 21:40, the Quickshell session)

- The local Quickshell is now built from upstream master `11ca60b` plus two patches (queue fix,
  cancellation-handler fix), installed as `quickshell 0.3.1-1.4`. The 0.3.1 backport, its
  `0.3.1-1.1`/`1.2` packages and the `test/sync-activation-0.3.1` tag are gone; the Test section
  above now points at `test/sync-activation` (master-based) and `1.4`.
- Live test (2026-10-07 05:54, the C1 session, with the user): release `723039a` installed (guard in), Quickshell
  `0.3.1-1.4`. Two overlapping plain `pkexec` requests, both approved with the key, screen recorded at ~5 fps:
  FIRST's header with FIRST's key 75.34–78.29 s; SECOND's header (no key yet) 78.48–78.68 s; SECOND's header with
  SECOND's key 78.88–79.26 s; closed 79.45 s. The key never showed under the other request's header. Both exited 0.
  Not done: the broken-order build (`test/sync-activation-0.3.1`) reproduction — skipped by agreement, 1.4 signals in
  the right order and the guard is the defence for future builds.
