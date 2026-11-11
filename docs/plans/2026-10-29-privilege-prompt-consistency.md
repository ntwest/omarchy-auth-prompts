---
kind: plan
status: partial
last_verified: 2026-11-02
---

# Privilege Prompt Consistency Implementation Plan

Prompt model and QML changes are integrated. Remote root approval keeps verified command context and separates identifiers into diagnostics. SSH and local polkit show their own available context without inventing command verification. The retained coordination ledger records component review, 71 offscreen captures, and an independent sampled visual review; installed-shell behavior was not reviewed. Full physical/installed prompt, keyboard, stale-request, and cancellation acceptance remains open in [Task F](2026-10-29-remote-privilege-parallel-delivery.md#task-f-integrate-validate-and-release). Do not repeat completed source work from the historical unchecked tasks below.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give SSH login, remote root approval and local polkit the same readable context order while preserving their distinct authority and cancellation behavior.

**Architecture:** Keep all controller, verifier, transport and reply behavior unchanged. Pure JavaScript models provide primary rows and optional diagnostics. Existing QML renders the context above the action control, with an initially collapsed diagnostics disclosure.

**Tech Stack:** Existing QML/QtQuick, JavaScript, Node assertions, qml6 offscreen software rendering and existing pytest wiring checks.

**Spec:** [Remote privilege approval design](../../plans/remote-privilege-approval-design.md), especially its card presentation requirements; [parallel delivery plan](2026-10-29-remote-privilege-parallel-delivery.md), Task C. The controller's frozen payload and diagnostics instruction overrides the older design example that shows Request in primary content.

The original review checkpoint used branch `privilege-parallel-ui` at base `c2723a26c78bb50be5d93cb3fe37da6ce0756b43`. Its accepted component is now integrated. Continue installed prompt and physical acceptance through Task F rather than restarting that worker plan.

## Global Constraints

- The installed main release `df471d8` is the working baseline. Only the direct laptop true path has this live acceptance, with main approval and key 0407.
- Keep transport authentication separate from command approval. Preserve the one-hour transport default, 24-hour maximum and original expiry. Each command keeps a fresh request, signature and 120-second approval route.
- Ordinary SSH support must use an explicit approval-enabled command tree. Do not attach existing unrelated processes or silently reinterpret an ordinary SSH socket as the checked approval channel.
- Root broker records and kernel process/cgroup membership remain authoritative. Environment variables, copied descriptors and display labels cannot establish scope membership.
- Unknown results never trigger automatic command resubmission or local authentication fallback.
- No worker installs on a live machine, restarts a live service, opens hardware authentication or changes enrolled pins. Root rollout is a separate supervised phase.
- Preserve basement root SSH's source restriction and forwarding prohibitions. Preserve existing keys and local authentication.
- Use separate worker worktrees and commits. Workers must preserve others' edits. One integration owner controls shared files. Preserve the existing untracked native build directory.
- Full suites run once per integrated candidate, serially. Workers run their scoped gates and tests. Use fixtures for malformed inputs and wrong-PIN cases. Never intentionally spend a real PIN retry.
- Freeze `PrivilegeModel.CAPABILITY`, `FIELDS`, `PHASES`, validation limits, raw argument rendering and payload acceptance. Keep SSH capability version 3. Add no payload fields or phases.
- Keep full internal Request IDs, Job IDs, request keys, turn sequence/start identities, cookies, reply paths and exact cancellation arguments unchanged. Displayed text grants no authority.
- Edit canonical sources only. Do not edit installed plugins, generated shared copies, native wire code, installers or the separate privilege-plugin controller.
- The controller owns README links, docgraph indexing/checks, full-suite execution, installation and shell restart.

## Review Focus

- A hostile argument resembling a heading, rich text, shell syntax or a Job ID must remain literal command content. Task 1 tests byte-for-byte rendering in every accepted phase.
- Controls and invalid UTF-8 in required context must refuse before PIN. Accepted argument controls must retain reversible escapes. Task 1 preserves this distinction.
- A stale close, old flow callback or collapsed diagnostics view must never redirect cancellation to a replacement card. Tasks 2 and 3 pin the existing exact identities.
- A long command or narrow screen must not hide the next action, complete route or the final argument. Task 4 captures normal and narrow fixtures at the command end.
- Terminal UI must not claim a root command completed successfully from a signing or transport event. Tasks 1 and 4 preserve the frozen phase set and verify closure separately.

## Ownership and current source facts

Modify only these product files and their named tests:

| Files | Responsibility |
| --- | --- |
| `ssh-askpass/plugin/PrivilegeModel.js`, `PrivilegeCard.qml`, `test-privilege-model.js` | Verified remote invocation presentation and diagnostics |
| `ssh-askpass/plugin/AskpassModel.js`, `shell.qml`, `test-model.js` | SSH login context, descriptions and diagnostic Job IDs |
| `polkit-dialog/PolkitModel.js`, `PolkitAgent.qml`, `test-model.js` | Local polkit context and existing authentication controls |
| `tests/preview-privilege-card.sh`, `tests/fixtures/privilege-card-preview/*` | Isolated screenshots and UI regression fixtures |

The controller granted the last row as a scope clarification during planning.

New fixture paths are `tests/fixtures/privilege-card-preview/build-prompt-fixtures.js`, `PromptFixtures.qml`, `qs/Ui/qmldir`, `qs/Ui/BorderSurface.qml` and `qs/Ui/OpticalGlyph.qml`. Extend the existing Commons fixture stubs only for values required by the extracted visuals. Generated QML and PNG files stay under ignored `.privilege-build/ui-preview/`.

The root model currently accepts eight phases: approval, pin, touch, queue, wait, retry, cancelled and failed. It has no completed phase. Its summary currently contains a shortened Request ID. The SSH seat parser recognizes one exact legacy string containing route, key, seat, Job, expiry and submitted description. Local polkit has a human action message, not the verified remote invocation payload.

## Exact presentation contract

Use a common maximum context width of `Style.space(540)`. Use seven-unit row spacing, ten-unit context padding and an eight-unit gap before the action control. Keep the existing icon square and input field sizes. Local polkit changes from its current 460-unit width to the same 540-unit maximum. Clamp all widths to the available panel width.

The order is heading, machine/account route, requesting machine, command or action, selected key/approval seat, expiry where available, state/next action, input or icon, then diagnostics. Essential route and state rows remain outside the command's scroll area. The command viewport remains bounded and scrollable. On very short screens the whole context may scroll, but the action control remains reachable. Retain existing font, theme, input guard, error feedback and accent selection.

| Prompt | Primary rows and authority wording |
| --- | --- |
| Remote root | `Approve root command on Basement`; `Runs on Basement · User: ntw → root`; `Requested through Main`; `Verified command arguments` with every numbered argument; `Approve on Laptop · Key 0407`; current approval expiry; phase action |
| Delegated SSH | Existing `Authorize SSH: ntw@Basement` heading; exact verified route such as `Main → ntw@Basement`; `Submitted description` block; `Approve on Laptop · Key: Owner 0407`; expiry; SSH action |
| Ordinary SSH | Existing `Authorize SSH: user@host` or unverified-host heading; available requesting-machine context; full existing prompt detail; SSH action. Do not invent seat, account, expiry or selected key when absent |
| Local polkit | `Authorize local action`; `Machine: This machine`; `Account: Local administrator`; `Requested action` with the complete plain-text polkit message; authentication method; local action |

Local polkit's account row describes the authentication role. It must not claim an exact selected identity, machine hostname or verified command arguments that the current interface does not supply. Use `Key: selected by local authentication` only while PAM actually requests a security key. Use `Method: account password` or `Method: fingerprint` for those existing modes. Do not label a local action message as an exact root invocation.

Retain the SSH root-login warning and unverified-host warning. SSH actions always say `log in` or `approve SSH`; remote root actions always say `approve this root command`. Distinct headings and warnings carry the difference even without color. Keep existing local, SSH and remote accents.

Diagnostics start collapsed and use a visible `Diagnostics` control with keyboard focus and Enter/Space activation. Expanding it shows the full root Request ID and key fingerprint, or the SSH Job ID. Collapse state resets on request replacement. Keep expiry in primary context. Do not add cookies, reply paths, PINs or raw signatures to diagnostics. Preserve `rows().requestId` and other current internal fields even when hidden.

Do not parse arbitrary descriptions for IDs. Extract a diagnostic Job ID only from the exact recognized seat grammar. An ambiguous or older seat label remains a single plain-text row, preserving its current compatibility behavior. A substring such as `Job:` inside `Submitted description` remains description text.

| State | Next action and controls |
| --- | --- |
| Root approval/pin | `Enter PIN and approve this root command`; existing masked PIN and submission guard |
| Root retry | `Enter the PIN again to approve this root command`; retain exact context and existing retry behavior |
| Root touch | `Touch the selected key to approve this root command`; no editable PIN |
| Root queue | `Waiting for the authentication queue`; retain context and expiry |
| Root wait | `Waiting for the target result`; no success or resubmit claim |
| Root cancelled/failed | Existing cancellation/failure wording; no editable PIN; existing cancellation semantics remain |
| SSH confirm/PIN/touch/wait | Existing confirm/PIN behavior; explicitly SSH-specific action; retain route, description and selected key where supplied |
| Local password/PIN/key/fingerprint/wait/failure | Existing flow state and input behavior; context appears above it; existing detailed warnings remain |
| Completed lifecycle | The existing controller closes the prompt. A fixture records the closed state; add no completed payload phase or success banner |

### Task 1: Separate root presentation from diagnostics

**Files:** Modify `ssh-askpass/plugin/PrivilegeModel.js`, `PrivilegeCard.qml`, `test-privilege-model.js`.

**Interfaces:** Preserve `validate(payload) -> boolean`, `rows(payload) -> object|null`, `afterSubmit(payload) -> {view,ms}` and all current row properties. Add `rows(payload).diagnostics -> [{text:string,level:string}]` and `rows(payload).action -> string`. Change only `summary` text to omit Request IDs. Move existing phase wording from QML into `action` without changing its meaning.

- [ ] **Step 1:** Add Node assertions that primary summary omits the full and shortened Request ID; diagnostics retain the exact ID and fingerprint. Assert all eight accepted phases retain identical numbered command bytes, route, key and expiry. Cover quotes, backslashes, empty arguments, `<b>`, shell substitution text, tabs/ESC/DEL as escaped argv bytes, invalid UTF-8 refusal, label controls refusal and the existing 16,384-byte rendered ceiling.
- [ ] **Step 2:** Run `node ssh-askpass/plugin/test-privilege-model.js`; confirm the new diagnostics/action assertions fail while existing contract assertions remain meaningful.
- [ ] **Step 3:** Add the display fields, remove the Request fragment from `summary`, and render diagnostics only behind disclosure. Keep the PIN handlers, signals, validation and `onPayloadChanged` input reset intact. Reset disclosure on Request ID replacement; do not derive cancellation from text or diagnostics.
- [ ] **Step 4:** Run the same Node test; expect `privilege model tests pass`. Add a negative assertion that `phase: "completed"` still refuses. Check all rendering remains `Text.PlainText` and command text remains monospace with no elision.
- [ ] **Step 5:** Commit only these owned files after scoped verification and controller-provided review.

### Task 2: Give SSH the same order without implying command approval

**Files:** Modify `ssh-askpass/plugin/AskpassModel.js`, `shell.qml`, `test-model.js`.

**Interfaces:** Add `seatPresentation(details:string) -> {primary:Array<{text,level}>,diagnostics:Array<{text,level}>}`. Recognize exactly the current `seatMessages` grammar. Keep `cardMessages(options) -> Array<{text,level}>` for primary messages, and add `diagnosticMessages(options) -> Array<{text,level}>`. Keep the current `labelText`, `cancelCommand`, `closeMatches`, `replyPathOk` and `afterSubmit` signatures and behavior.

- [ ] **Step 1:** Add Node assertions for exact seat grammar, expiry staying primary, Job ID only in diagnostics, descriptions containing fake Job labels, ambiguous separators, 80-character machine names and literal markup. Assert valid primary rows retain the SSH route and `Submitted description` label in confirm, PIN, touch and wait views.
- [ ] **Step 2:** Run `node ssh-askpass/plugin/test-model.js`; confirm the new presentation assertions fail.
- [ ] **Step 3:** Replace QML's positional `displayMessages` splice with the model's declared order. Add diagnostics disclosure below the action, keep the full description inside a bounded scrollable plain-text monospace block, and keep root-login/unverified warnings above context.
- [ ] **Step 4:** Extend exact-cancellation tests with two distinct request keys and turn sequence/start pairs. Assert stale close cannot close the successor, empty/malformed keys cannot close anything, and cancellation argv still names only the installed launcher plus exact sequence/start. Preserve replacement's unanswered FIFO cancellation, input clearing, timeout, persistent touch and preview no-reply behavior. Run the Node test; expect all assertions pass.
- [ ] **Step 5:** Commit only these owned files after scoped verification and controller-provided review.

### Task 3: Align local polkit using only its available context

**Files:** Modify `polkit-dialog/PolkitModel.js`, `PolkitAgent.qml`, `test-model.js`.

**Interfaces:** Add `localPresentation(options:{message:string,mode:string}) -> {heading:string,machine:string,account:string,actionLabel:string,action:string,method:string}`. `action` preserves the complete polkit message; `actionLabel` is `Requested action`. Supported mode values are password, pin, key, fingerprint and waiting. Other values use generic local authentication wording. Existing `authorizationLabel` remains unchanged for companion labels and cancellation notices.

- [ ] **Step 1:** Add Node assertions for each mode, generic fallback, literal markup/control-containing incoming message text, and long action messages. Assert no exact remote invocation or selected hardware identity is fabricated. Keep existing PIN tries, queue, input guard and flow identity assertions.
- [ ] **Step 2:** Run `node polkit-dialog/test-model.js`; confirm only the new interface assertions fail.
- [ ] **Step 3:** Render the new context above the existing action control at the shared width and spacing. Place the complete action message in a bounded wrapping block. Preserve active flow, response submission, password masking, helper processes, settings, timers, lock handling and companion messages.
- [ ] **Step 4:** Run the Node test and read-only wiring tests with `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_polkit_card_wiring.py tests/test_polkit_auth_order_wiring.py`. Expect all pass. Verify stale callback cookie checks remain before UI mutation and `cancelRequest` still sends companion cancel before cancelling its current flow. No tests may contact PAM or hardware.
- [ ] **Step 5:** Commit only these owned files after scoped verification and controller-provided review. Ask the integration owner to handle any shared test change if an existing source-text assertion needs updating.

### Task 4: Capture isolated visual fixtures and review the complete branch

**Files:** Modify `tests/preview-privilege-card.sh`, existing `EndPreview.qml`, `AccentProbe.qml` and Commons stubs. Create only the fixture paths declared above.

**Interfaces:** `node tests/fixtures/privilege-card-preview/build-prompt-fixtures.js --output .privilege-build/ui-preview` writes standalone test QML. The generated fixtures take static model rows and canonical visual subtrees. `tests/preview-privilege-card.sh` renders them with `QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software qml6` and saves PNGs under `.privilege-build/ui-preview/`.

- [ ] **Step 1:** Correct `EndPreview.qml` to the exact existing capability version 3 fields. Keep all synthetic public values, `preview: true`, long argv and final-argument marker. Preserve normal 540-unit and narrow 340-unit captures. Add assertions that the model accepts the fixture before scrolling or saving.
- [ ] **Step 2:** Build the SSH/polkit screenshot harness from their canonical final `PanelWindow` visual subtrees. The generator replaces only the window wrapper with an ordinary offscreen Window/Item and removes Wlr/exclusion properties. Provide static root properties/functions and test-only Commons/Ui stubs. Do not load either canonical controller root, PolkitAgent service, Process, IpcHandler, timers that run helpers, InstallPaths or Quickshell. Reject output containing those live facilities. Fail if the expected source boundary or removal lines change.
- [ ] **Step 3:** Generate fixture states for delegated and ordinary SSH PIN/confirm/touch/wait, root SSH warning, unverified SSH, local polkit password/PIN/touch/fingerprint/wait/error, and all eight root phases. Include closed/completed lifecycle as an empty fixture, diagnostics collapsed/expanded, long machine names, hostile descriptions/argv, command-end scroll and dark/light accents. Keep PREVIEW labels visible.
- [ ] **Step 4:** Run `bash tests/preview-privilege-card.sh`; expect accepted fixture payloads, readable distinct accent checks, reachable final command markers and saved PNGs at both widths. Run the three owned Node suites again and `git diff --check`; expect success. Do not run the full suite or `tools/contact_sheet.py`, which sends IPC to installed plugins and captures the live desktop.
- [ ] **Step 5:** Have the controller supply independent visual review and code review. Review native-size screenshots and crops for route/action readability, literal text, diagnostic disclosure, preserved warnings, visible key/context in every state and complete command reachability. Record that extracted-subtree fixtures prove visual layout, while Node/wiring checks and code review cover controllers. They do not prove installed-shell behavior.
- [ ] **Step 6:** Report exact commits, changed paths, scoped commands and outputs, screenshot paths, review findings/dispositions and remaining integration checks. Stop for the controller's serial integrated suite and supervised deployment.

## Review checkpoint and integration boundaries

The component implementation and offscreen review are recorded in the opening status summary. Installed-shell acceptance remains open. The three JavaScript suites and polkit wiring modules cover the component; repository-wide gates and supervised deployment remain with the integrator.

The controller must link and index this plan from its owned documentation, since docgraph MCP resolves the worker path to the main repository. The worker must not rebuild or stage another worktree's documentation index. This branch stages the new plan only.

The retained ledger records completed component review and the plan's earlier prose passes. New layout changes require matching tests and review. Preserve frontmatter, the Superpowers header, and required headings during readability editing.
