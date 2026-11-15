---
kind: architecture
status: active
owner: ntw
created: 2026-11-06
last_verified: 2026-11-14
---

# Shared authentication card

Local Polkit, SSH askpass and remote root approval use one compact card. The canonical [AuthCard.qml](../../auth-ui/AuthCard.qml) owns presentation. Each release packages identical regular-file copies for the isolated plugins. Existing adapters retain request validation, credential submission, cancellation, expiry and authentication state.

## Short summary and keyboard controls

The title identifies the requesting process and operation, such as “Codex · pkexec” or “SSH ntw@Main”. It is not limited to installing software. The adapter receives the actual requested action or command. Optional agent-provided names do not choose the trusted process summary.

When the requesting process is missing, the title is the operation from the action, such as “Manage system service or unit files”. A known process keeps a title such as “Codex · pkexec”. The full action stays visible in Details. An empty action uses “Authorize”.

The compact card has no Cancel or Approve buttons. Escape cancels. Enter submits only when the current controller state accepts keyboard input. Key touch continues through the existing authentication controller. Touch and biometric states use the icon. Critical warnings and verified remote commands remain visible.

Details is a button that expands the same window downward and may widen it. The top edge stays anchored within the screen. The summary and authentication control stay visible. Details can collapse again; long text supports keyboard scrolling. A new request clears secrets and collapses Details. Preview cards cannot submit credentials, and expired remote requests disable PIN input.

## A card that appears ignores keys briefly

Each time a polkit card appears, it ignores keys for 400 milliseconds and then clears its field. A card that takes the keyboard while the user types elsewhere must not take an Escape, which would cancel the request, or a password's first letters. While the guard is on, Enter and Escape do nothing and the field is read-only. The SSH and root cards do not use the guard.

Evidence: [canonical card](../../auth-ui/AuthCard.qml) `inputGuard`, [Polkit adapter](../../polkit-dialog/PolkitAgent.qml) and `inputGuardMs` in [PolkitModel.js](../../polkit-dialog/PolkitModel.js). Verified 2026-11-14 by source inspection.

## Tries lines warn before a PIN blocks

With exactly one key plugged in, the SSH and polkit PIN prompts show the key's remaining PIN tries under the field. Four or more read "N PIN tries left" in a muted style. Two or three read "Only N PIN tries left" as a warning. One or none reads "Last PIN attempt — another mistake blocks the key" as critical. With no reading or two keys, the line is empty.

On the SSH card, a key with a fingerprint sensor shows "N fingerprint tries left" on the touch view instead. Three wrong PINs in a row block the key until it is replugged, and the turn queue posts that reminder separately.

Evidence: `pinNote` and `fingerNote` in [AskpassModel.js](../../ssh-askpass/plugin/AskpassModel.js) and its twin `pinTriesNote` in [PolkitModel.js](../../polkit-dialog/PolkitModel.js). Tests: [SSH card model](../../ssh-askpass/plugin/test-model.js) and [polkit card model](../../polkit-dialog/test-model.js). Verified 2026-11-14 by source inspection.

## v4 cards show no single key label

A root approval card for protocol v4 names no single key, because the seat chooses the key at signing time. The PIN field reads "Security key PIN" in place of "PIN for key 0407". The touch status reads "Touch your security key" in place of "Touch key 0407", and the touch action line reads "Touch your security key to approve this root command". Details gains one row, "Allowed keys: 0406, 0407", listing the route's keys. The card JSON carries `keyLabel` as an empty string and `keyLabels` as one to eight labels, each made of letters, digits, underscore or hyphen. A v2 card keeps its single key label and has no "Allowed keys" row ([root card model](../../ssh-askpass/plugin/PrivilegeModel.js), [test](../../ssh-askpass/plugin/test-privilege-model.js)).

**Open item: the card cannot say "touch again".** If the first key handle fails, the seat tries the next one and the owner sees a second touch prompt with the same text. The card cannot change its text during a request, so "Touch again to try key N" is deferred to phase 2. A missed touch looks the same as a wrong first guess, because OpenSSH reports both with one error.

Nothing built for v4 is installed, so no live card shows these texts yet. The text checks are model tests in the card test suite. Verified 2026-11-14 by source inspection.

## Details separates sources of information

Details shows available full action text, exact arguments, process attribution and authentication instructions. Unsafe command arguments use Bash ANSI-C quoting; the original escaped bytes remain available. Missing process metadata is shown as unavailable.

Local attribution requires a current PID and start identity. Launching through another desktop process can change the visible ancestry. Test launchers must not be presented as proof that the original agent remains the requester.

Delegated SSH can report its remote job PID, start identity and invocation before command execution. These appear as “Remote job process” and “Reported by” the requester machine. The approval seat does not independently verify the remote process table. A wrapper identifies its job, rather than an arbitrary SSH descendant. The normal `ssh-seat-remote` job retains PID and start identity while executing SSH.

Applications may supply `OMARCHY_AUTH_AGENT_CONTEXT` JSON with bounded `agent`, `session`, `cwd` and `reason` text. Details labels these fields as provided by the requesting application. Missing, malformed or oversized metadata is discarded without blocking authentication. It is never an authorization input or a verified process fact.

The turn captures local optional context before exec. The local wrapper removes the variable before running `pkexec`. Delegated jobs carry their optional display snapshot through the existing readiness handshake and bind it to that job's prompt. This is supported by local Polkit, SSH askpass and delegated SSH. The remote root protocol has not been extended to carry all agent fields.

## Prompts retain distinct meanings

| Prompt family | Shared presentation | Controller boundary |
| --- | --- | --- |
| Local Polkit | Actual action, password/PIN/touch or other available method, requester Details. | Local Polkit chooses and verifies authentication. |
| Ordinary SSH and shared askpass | SSH destination or supplied question, available credentials, warnings and Details. | SSH/askpass retains its own request and reply binding. |
| Delegated SSH | SSH title, remote approval accent, reported remote process and optional agent context. | The constrained SEAT signing service owns the job. |
| Remote root | Verified command and target, remote approval accent, expiry and controller state. | Root enrollment, broker and hardware signature own authority. |

Ordinary SSH has its own accent. Delegated SSH uses the remote approval accent, distinct from ordinary SSH and local Polkit. Existing contrast and color-separation fallback remains in force. Sharing the card does not turn a successful SSH login into root authorization.

## Verification

The shared UI ran on main and Legion after shell restarts. A plugin rescan alone can retain old QML in the engine cache and does not prove a new card is loaded. Later helpers can update without a UI reload when the card bytes are unchanged.

The current card passed twenty Qt behavior checks plus model and shell tests. The preview suite covered ordinary and delegated SSH, shared HTTPS questions, local methods and waits, remote phases, expiry, uncertain results, and narrow/short screens. Historical preview runs and sampled visual reviews are retained in the [delivery history](../_archive/context/2026-11-06-remote-privilege-state.md). Automated coverage is not a claim that every physical combination has been tested.

Main and Legion completed real SSH and local approval demonstrations. The later four-machine rollout installed the same UI bytes and enabled the three root approval panels. A full cached Polkit/SSH shell reload and visual acceptance on basement and Asus remains to be confirmed. The [deployment architecture](remote-privilege-deployment.md) records exact coverage.

## Evidence

- Code: [canonical card](../../auth-ui/AuthCard.qml), [Polkit adapter](../../polkit-dialog/PolkitAgent.qml), [SSH adapter](../../ssh-askpass/plugin/shell.qml), [root adapter](../../ssh-askpass/privilege-plugin/shell.qml), [agent context](../../lib/agent_context.py), and [remote job context](../../lib/seat_request_details.py).
- Tests: [Qt card behavior](../../tests/fixtures/auth-card/tst_auth_card.qml), [presentation models](../../tests/test-auth-presentation.js), [agent context](../../tests/test_agent_context.py), and [remote prompt context](../../tests/test_seat_prompt_context.py).
- Lifecycle: the completed UI plan was removed on 2026-11-14; current truth lives here.
- Verified: November 6, 2026, from existing source, gate results and recorded live demonstrations. The input guard and tries-line sections were verified 2026-11-14 by source inspection. Broader acceptance remains in the [roadmap](../../plans/README.md).
