---
kind: architecture
status: built
owner: ntw
created: 2026-11-06
last_verified: 2026-12-05
---

# Shared authentication card

Local Polkit and SSH askpass use one compact card. The remote-approval seat reuses it for remote root requests. The card's own states and pictures are documented in auth-cards (`/mnt/work/projects/auth-cards/docs/architecture/README.md`); this page covers how this repository's two adapters drive it. The card is `plugin/AuthCard.qml` in the sibling auth-cards repository (`/mnt/work/projects/auth-cards`), the only source of the card; this repository holds no copy. The installer needs `--auth-card PATH` (or an active release to carry the card from) and packages identical regular-file copies into the polkit and ssh-askpass plugins. A host without an auth-cards checkout first copies `plugin/AuthCard.qml` from main's checkout, then passes that copy with `--auth-card`; later installs carry the card forward from the active release. The decision is [ADR 0001](../adr/0001-local-polkit-shares-auth-card.md). The release version ends in `-card-<digest>`. Existing adapters retain request validation, credential submission, cancellation, expiry and authentication state.

## Short summary and keyboard controls

The title identifies the requesting process and operation, such as “Codex · pkexec” or “SSH ntw@Main”. It is not limited to installing software. The adapter receives the actual requested action or command. Optional agent-provided names do not choose the trusted process summary.

When the requesting process is missing, the title is the operation from the action, such as “Manage system service or unit files”. A known process keeps a title such as “Codex · pkexec”. The full action stays visible in Details. An empty action uses “Authorize”.

The compact card has no Cancel or Approve buttons. Escape cancels. Enter submits only when the current controller state accepts keyboard input. Key touch continues through the existing authentication controller. Touch and biometric states use the icon. Critical warnings and verified remote commands remain visible.

Details is a button that expands the same window downward and may widen it. The top edge stays anchored within the screen. The summary and authentication control stay visible. Details can collapse again; long text supports keyboard scrolling. A new request clears secrets and collapses Details. Preview cards cannot submit credentials, and expired remote requests disable PIN input.

## A card that appears ignores keys briefly

Each time a polkit card appears, it ignores keys for 400 milliseconds and then clears its field. A card that takes the keyboard while the user types elsewhere must not take an Escape, which would cancel the request, or a password's first letters. While the guard is on, Enter and Escape do nothing and the field is read-only. The SSH and root cards do not use the guard.

Evidence: the auth-cards card (`plugin/AuthCard.qml` in the auth-cards repository) `inputGuard`, [Polkit adapter](../../polkit-dialog/PolkitAgent.qml) and `inputGuardMs` in [PolkitModel.js](../../polkit-dialog/PolkitModel.js). Verified 2026-11-14 by source inspection.

## Tries lines warn before a PIN blocks

With exactly one key plugged in, the SSH and polkit PIN prompts show the key's remaining PIN tries under the field. Four or more read "N PIN tries left" in a muted style. Two or three read "Only N PIN tries left" as a warning. One or none reads "Last PIN attempt — another mistake blocks the key" as critical. With no reading or two keys, the line is empty.

On the SSH card, a key with a fingerprint sensor shows "N fingerprint tries left" on the touch view instead. Three wrong PINs in a row block the key until it is replugged, and the turn queue posts that reminder separately.

Evidence: `pinNote` and `fingerNote` in [AskpassModel.js](../../ssh-askpass/plugin/AskpassModel.js) and its twin `pinTriesNote` in [PolkitModel.js](../../polkit-dialog/PolkitModel.js). Tests: [SSH card model](../../ssh-askpass/plugin/test-model.js) and [polkit card model](../../polkit-dialog/test-model.js). Verified 2026-11-14 by source inspection.

## The local card counts down a 30 second touch

When the polkit card asks for a touch, it shows the seconds left after the summary, as " · 30 s", counting down from `KEY_TOUCH_S`. At zero the card cancels the request. Typing a password or PIN never expires. When PAM asks for another touch, as after a failed first attempt, the countdown starts again from 30. The card owns this limit, so time spent waiting in the turn queue does not use up the touch time.

The card also shows the host, the user the command runs as and the command itself. They come from polkit's own message ("Authentication is needed to run `X' as the super user"), which polkitd writes, never from the requester's text. Each is escaped and shortened before display.

Evidence: `KEY_TOUCH_S`, `secondsLeft`, `expiresNow`, `countdownText`, `runCommand` and `requestFacts` in [PolkitModel.js](../../polkit-dialog/PolkitModel.js), and the card wiring in [PolkitAgent.qml](../../polkit-dialog/PolkitAgent.qml). Tests: the countdown and request-fact checks in [polkit test-model.js](../../polkit-dialog/test-model.js) and [test_polkit_card_wiring.py](../../tests/test_polkit_card_wiring.py). Verified 2026-12-05 by source inspection.

## A request held for a seat shows no card

While a request is held hidden on a locked screen for a remote seat, `cardVisible` returns false, so nothing appears on the locked host. The hold rules are in [local authentication](local-authentication.md#the-polkit-companion-claims-helpers-and-decides-visibility).

## The SSH card looks and reads differently from a root prompt

The SSH card takes the opposite hue of the polkit accent, so a remote login never looks like a local root prompt. Grey themes, with saturation under 0.2, use `#3fa7d6`. `[ssh-askpass] accent` and `border` in `shell.toml` override it.

The title reads "Authorize SSH: <user@host>" from the verified turn entry, or "Authorize SSH: unverified host" without one. A git HTTPS question reads "Authorize git: &lt;site&gt;", or "Authorize git: unknown site". The touch line reads "Touch your security key to log in", or "Touch the blinking key to log in" with two or more keys plugged in. The key icon pulses according to `[polkit] security-key-icon-blink`: `always`, `multiple` (the default) or `never`.

The plugin writes a reply only to the askpass's own FIFO, `/run/user/<uid>/omarchy-auth-prompts/ssh-askpass/r.<12 hex>`, and refuses any other path. The write runs in a child, `timeout 5`, that checks the path is a FIFO owned by the user and writes with `dd conv=nocreat`. So a vanished askpass never leaves a regular file holding a PIN. The askpass hides the card and removes its FIFO on SIGTERM or when the reply times out.

Evidence: [shell.qml](../../ssh-askpass/plugin/shell.qml) `preferredAccent` and `replyProc`, and [AskpassModel.js](../../ssh-askpass/plugin/AskpassModel.js). Tests: [SSH card model](../../ssh-askpass/plugin/test-model.js) and [test_askpass.py](../../tests/test_askpass.py), including `test_payload_names_git_only_for_gits_own_prompt`, `test_sigterm_in_pin_mode_hides_and_removes_the_fifo` and `test_reply_timeout_hides_and_removes_the_fifo`. Verified 2026-12-05 by source inspection.

## Details separates sources of information

Details shows available full action text, exact arguments, process attribution and authentication instructions. Unsafe command arguments use Bash ANSI-C quoting; the original escaped bytes remain available. Missing process metadata is shown as unavailable.

Local attribution requires a current PID and start identity. Launching through another desktop process can change the visible ancestry. Test launchers must not be presented as proof that the original agent remains the requester.

The "Remote job process" and "Reported by" rows are gone. Delegated SSH was their only caller, and auth-cards `463dd6a` removed them on 2026-12-01.

Applications may supply `OMARCHY_AUTH_AGENT_CONTEXT` JSON with bounded `agent`, `session`, `cwd` and `reason` text. Details labels these fields as provided by the requesting application. Missing, malformed or oversized metadata is discarded without blocking authentication. It is never an authorization input or a verified process fact.

The turn captures local optional context before exec. The local wrapper removes the variable before running `pkexec`. Local Polkit and SSH askpass support it.

## Prompts retain distinct meanings

| Prompt family | Shared presentation | Controller boundary |
| --- | --- | --- |
| Local Polkit | Actual action, password/PIN/touch or other available method, requester Details. | Local Polkit chooses and verifies authentication. |
| SSH askpass | SSH destination or supplied question, available credentials, warnings and Details. | SSH/askpass retains its own request and reply binding. |

Ordinary SSH has its own accent, distinct from local Polkit. Existing contrast and color-separation fallback remains in force. Sharing the card does not turn a successful SSH login into root authorization.

## A new card needs a shell restart

A new card needs a shell restart, because a plugin rescan alone can keep old QML in the engine cache and so does not prove a new card is loaded. The installer restarts the shell when no authentication prompt is live. Later helper updates need no reload when the card bytes are unchanged. Release `323aa3d` with card digest `6057deb3dc02` was installed and the shell restarted on all four machines on 5 December 2026; see the [current state](../context/current-state.md).

## Evidence

- Code: the auth-cards card (`plugin/AuthCard.qml` in the auth-cards repository), [Polkit adapter](../../polkit-dialog/PolkitAgent.qml), [SSH adapter](../../ssh-askpass/plugin/shell.qml), and [agent context](../../authprompts/turns/agent_context.py).
- Tests: the card's Qt behavior tests live in auth-cards (`just check` there); here, [presentation models](../../tests/test-auth-presentation.js), and [agent context](../../tests/test_agent_context.py).
- Lifecycle: the completed UI plan was removed on 2026-11-14. The v4 seat-card texts this page used to describe belonged to the root broker removed on 2026-12-01; auth-cards no longer carries them.
- Verified: November 6, 2026, from existing source, gate results and recorded live demonstrations. The input guard and tries-line sections were verified 2026-11-14, and the countdown, held request and SSH card sections 2026-12-05, by source inspection.
