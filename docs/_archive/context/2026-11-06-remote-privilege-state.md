---
kind: context
status: retired
owner: ntw
created: 2026-11-02
last_verified: 2026-11-06
---

# Historical remote privilege checkpoints

This is a frozen pre-consolidation snapshot. Statements about active plans, pending installation or current releases describe their original checkpoint. Use the [deployment architecture](../../architecture/remote-privilege-deployment.md) and [roadmap](../../../plans/README.md) for current truth.

The current enrollment covers four targets and three approval seats at generation two. The [four-machine rollout](#four-machine-rollout) records validation and remaining physical checks.

The simplified feature is installed and working on main and the laptop. Main approved repeated root commands with physical key 0407 through the ordinary installed CLI. Output `0`, exit statuses zero and one, cancellation, route reopening, busy restart refusal, and approval after idle restart all passed on November 4.

The owner resumed work under the simplification plan (`docs/plans/2026-11-04-remote-privilege-simplification.md`, removed 2026-11-14; in Git at `ce94c33`) and selected manual deployment. No upgrade or reinstall tool was used. The [architecture](../../architecture/remote-privilege.md#manual-operation-on-main-and-the-laptop) now owns the operating procedure. The November 3 review and upgrade evidence below remain historical checkpoints, not instructions to resume that work.

This accepts the main-seat/laptop-requester-and-target route with key 0407. Other physical-key routes, onward execution, crash/reboot, and the complete product matrix remain separate work.

Work is on `ssh-seat-signing-design` in `/mnt/work/worktrees/omarchy-auth-prompts/ssh-seat-signing-design`. The frozen proof source is `982306a7b43d096fc28d775c78c94888e4164117`. Later documentation commits do not broaden its runtime claims.

## Four-machine rollout

User release `20261106-four-host-34654e4de6c9` is installed on main, Legion, basement and Asus. All four root brokers are enabled at policy generation two. Root enrollment contains twelve direct requester/target and approval-seat combinations: each of the four targets can use main, Legion or Asus as its approval seat. The approval panels are enabled on those three machines; basement remains a target only.

Main and Legion retained their broker identities and advanced their counters from one to two through the native maintenance operation. The manual replacement retained one outcome-store file on main and sixteen on Legion. Fifteen settled Legion authentication records from generation one were archived. No committed job was active at retirement. Backups are under `/var/lib/omarchy-privilege-staging/manual-four-host-20261106/` on the affected machine.

Fresh startup exposed two defects. Initial activation tried to release masks from a previous runtime; that operation now runs only for restart/reactivation. The first policy namespace setup also created previously absent empty polkit directories. Basement and Asus now use newly measured snapshots with those directories present. Their policy generations remained two throughout recovery, and no root command was admitted during the failed starts.

The native approval-service fix selects the local seat by proving its root-owned software key against enrollment, then filters admission, signing and inbox routes to that seat. The full target-broker policy stays intact. The installed seat-service SHA-256 is `b6c4ec6a2d99f8e1c3401dc830aa7cd3c0d17c3b763dfbff519b69cf11b84a83`; lifecycle helper SHA-256 is `6e033c6ff28d7159d48da395932f57904893317bac2578b11d7458c5ff0ac30d`.

The final Python suite passed 4,432 tests with 171 skips, plus JavaScript, shell and eighteen Qt checks. The native change passed project formatting, a targeted strict build, touched-file clang-tidy, its seat-configuration test and focused review. A complete native-tree lint/test rerun is not claimed.

Local root on main and the real main-to-Legion `id -u` request returned zero. Basement and Asus live requests are still being checked. Physical approval from Legion and Asus has not been repeated in this rollout. Exact artifacts and execution logs are retained in `.privilege-build/four-host-rollout-20261106/`.

## Shared authentication UI

The earlier shared UI rollout installed user release `20261106-auth-ui-4e1a9ff8e6d5` on main and the laptop, with manifest SHA-256 `fff3eaa84dc3d7aab71a594150c6749dce05cd1f44d6b7b9e164e07883ac3476`. Both shells loaded the new UI after successful restarts. Main restarted again for the corrected helper release. The laptop locked before that second restart; its already-loaded UI is byte-identical, and its installed launchers select the corrected helpers. Both SSH approval plugins reported the complete version-3 capability. All five existing native SEAT signer files are byte-identical to the preceding main release; root artifacts were not replaced.

Details now expands downward within the same card instead of replacing the prompt. The card can widen, while the summary and current authentication control remain visible. The current UI passed 18 Qt behavior checks, model and shell tests, 4,416 Python tests with 171 skips, Ruff and basedpyright, and 143 preview captures. The preceding larger-dialog version was visually verified in native Polkit previews on both machines after shell restarts.

All three requested real `true` calls on main returned 0. The first local call targeted key authentication, but its method was not separately confirmed. The password call completed after the owner confirmed readiness to test with the key unplugged. The fresh SSH call completed after the owner confirmed reconnection, using explicit key 0407 with multiplexing disabled for that call. Existing SSH masters were preserved, and the authentication queue was empty afterward.

On November 6, both a fresh main-to-laptop `true` and delegated laptop-to-main `true` returned 0, with approval on main for the delegated job. The delegated SSH color gap was corrected and visually verified on main; the later release adds an optional remote job PID/start/invocation report and optional agent context. Details distinguishes the requester machine’s report from application-provided agent text.

The first new live test established its reusable connection but exposed a held-launcher PATH lookup regression before onward authentication. The controlled-PATH correction passed a real bare-command regression, 34 scoped SSH tests with 18 skips, Ruff and basedpyright. It is installed on both participants. Repeat delegated job `5d5ed3195f583c8391f7bcc10d83502b` ran `ssh-seat-remote main true` from the laptop with optional Codex context and returned 0. Both authentication queues were empty afterward. This proves the corrected live launch and signing path; individual Details fields were covered by automated UI checks rather than a captured live expanded card.

The initial November 5 optional-context release on main was `20261105-auth-ui-fcb2e1255539`, with manifest SHA-256 `501554a5b317105f7862a48958aff0149484e41c47ffbc3aeee92d9600cb5684`. The laptop initially remained on `20261104-auth-ui-19de6073e743` while locked; its later unlock allowed deployment to both machines.

The November 5 follow-up passed 4,403 Python tests with 171 skips, JavaScript and wrapper checks, 13 Qt behavior checks, Ruff and basedpyright, and 139 preview captures. A real direct Codex request on main retained the registered process identity and its optional agent/session/directory/reason snapshot. Main's loaded card shows the new short title. The [architecture](../../architecture/remote-privilege.md#shared-authentication-presentation) records the optional-context contract and its local Polkit/SSH scope.

The earlier November 4 release on both machines was `20261104-auth-ui-19de6073e743`, with manifest SHA-256 `478415d26c92b792b3ebf43f47f530bd145a93d86c6216cd26803470be2ea4dd`.

On November 4, both shells were restarted, and screenshots confirm that real Polkit and SSH preview paths load the new card on main and the laptop. Main's remote approval plugin reports its complete version-3 capability after restart. The laptop's remote approval panel remains disabled because main is the approval seat. A plugin rescan alone retained old QML in the engine cache, so it does not prove runtime activation.

The November 4 project suite passed 4,392 Python tests with 171 skips, JavaScript and shell checks, and 11 Qt behavior checks. Ruff and basedpyright passed. The preview suite produced 135 fresh captures across 66 states, including narrow and short-screen probes. Focused packaging and input-guard tests passed after restoring preview backdrop compatibility. Three production QML components compiled without instantiating an extra Polkit agent. These checks do not repeat physical-key acceptance.

The updated contact sheet is `/home/ntw/Pictures/shared-auth-ui-2026-11-04/contact-sheet.png`. The [architecture](../../architecture/remote-privilege.md#shared-authentication-presentation) owns the shared component boundary. The implementation plan (`docs/plans/2026-11-04-shared-auth-ui.md`, removed 2026-11-14; in Git at `ce94c33`) records the completed runtime checks.

## Completed source and bounded acceptance

The [remote privilege architecture](../../architecture/remote-privilege.md) records direct ownership, output, authentication settlement, checked transport reuse, and lifecycle prerequisites. The [seat-signing architecture](../../architecture/seat-signing.md) records the separate implemented SSH job/session service.

The [accepted proof report](../retired-privilege-20261201/research/2026-11-01-direct-queued-software-seat-proof.md) covers five same-source guests. Its retained gates passed 75 native tests per guest and 3,745 Python tests with 171 skips, plus JavaScript, shell, Ruff, and basedpyright checks. These results belong to that frozen source. The documentation migration ran no new source suite.

Earlier failed component guests remain failed. Their stdout-duplication problem is historical evidence, not the present direct-path blocker. The installed Broker now binds the original requester's output in the accepted bounded proof.

## Next integration and acceptance

The inbox and CLI integration build (`docs/plans/2026-11-02-inbox-cli-integration.md`, removed 2026-11-14; in Git at `ce94c33`) now supplies source for native PICV registration, a supervised seat controller and relay, bounded freshness exchanges, ordinary CLI dispatch, interactive entry, the original-requester wrapper, and detached status. The default CLI uses the enrolled runtime and refuses missing root generation or unavailable transport. Native verification passed, but full runtime acceptance remains open.

The install-preparation project run passed 3,908 Python tests with 171 skips in 278.66 seconds. JavaScript and shell tests also passed. Ruff and basedpyright passed. Native format, strict build, whole-project tidy, and all 85 CTests passed. Both language reviews found no remaining actionable production findings after corrections and rechecks. These source checks do not extend the five accepted guests' runtime claims.

A fresh isolated guest collected genuine production PICV registration. Native code refused release before verification. Controller readiness was lost after its retained SSH passenger died.

Its collector remains `accepted:false`. This bounded collection did not test PAP2 approval, privileged command output or exit status, or the installed Wayland UI. The integration plan retains its frozen source and evidence pointers.

The old lifecycle acceptance does not prove concurrent handoffs, crash/reboot, or committed-job replacement. Fresh production onboarding still needs prerequisite ordering. Full physical and release acceptance remain open. The [intent map](../../context/intent-map.md) retains these gaps in dependency order.

The six orphan advisories are resolved by links from the architecture index. Strict docgraph now reports no issues. Install preparation also added the missing `privilege-seat` launcher and its authentication-free `--version` query.

## Root upgrade source and acceptance

The owner approved building and testing the root upgrade (`docs/specs/2026-11-02-remote-privilege-root-upgrade-design.md`, removed 2026-11-14; in Git at `ce94c33`), then installing the full feature. The implementation plan (`docs/plans/2026-11-02-remote-privilege-root-upgrade.md`, removed 2026-11-14; in Git at `ce94c33`) stays active. Its final gates and real guest acceptance must pass before any live root or user activation.

The working source includes the pinned bootstrap, journaled coordinator, native settlement producers, legacy guard, and paired service retirement. The [architecture](../../architecture/remote-privilege.md#root-upgrades-keep-admission-closed-during-replacement) records their contracts. Later fixes preserve original namespace descriptors, remove only verified stale sockets after zero-job auditing, and safely reprepare policy at an unchanged epoch. Plan-bound historical mask records bridge verified old and target policy publication. Recovery rejects bytes outside those two verified versions.

The latest complete primary serial checkpoint passed 4,331 tests with 171 skips in 286.11 seconds. It precedes the latest paired-startup correction and is not the final integrated release gate. Native format, strict build, tidy, and all 92 tests passed. Focused native review found no actionable findings.

All 13 matched root-upgrade guest cases completed on candidate `8422cc2a0cf54eb60d66cd97b25559e06628e802e4376b0259ae4be279590e8d`. They cover legacy and modern upgrades, acknowledgement crash, default resume and rollback, resume and rollback after backup, profile preparation, and user alignment, source-order refusal, and genuinely disabled old runtime. Each retained collection reports complete with actual guest exit 0 and `accepted:false`.

The controlled source is `99aae45b67dd518d737bb6d61324e3f0e2a0e3b1`, with source-manifest SHA256 `9551905b2bbdc8c8e97365f347406328580802a02c2b72188bbfdbb8311346fb`. Exact report and serial hashes are in `.privilege-build/root-upgrade-disabled-policy-binding-20261103/matrix-results.json`. The disabled case uses the captured old lifecycle to move counter 1 to 2 without replacing the Broker, then performs the real upgrade to 3. Native fixes strictly pin stock authority when no owned authority record exists and bind the old policy generation to the verified CLOSE receipt. Each fix passed the full 92-test gate and review with no actionable findings.

This matrix establishes the tested root-upgrade cases, not paired approval, active committed-job conservation, participant-generation mismatch, physical-key acceptance, or deployment. Earlier failed attempts remain failed. The modern root-upgrade case also preserves the existing profile inode and fs-verity identity. The paired fixture's profile-reuse path still needs runtime validation.

The exact public main runtime fixture remains at `.privilege-build/root-upgrade-legacy-main-public/`. Its inventory SHA256 is `afc3cbce34e02123c1cbcfb52b523aca753d587088e71c2188be3d788d973fc4`. It contains public artifacts and recorded absences, not host private keys. Compatibility profiles remain lab-only evidence bound to their own candidate and actual guest report.

The laptop public 37-artifact runtime inventory is also captured at `.privilege-build/root-upgrade-legacy-laptop-public/`, SHA256 `1db71861a3ef16a33afa013d7e1d86340b4ae5c06a7eb8ba1e652d42498b1da0`. Its own matched-candidate compatibility profile SHA256 is `9f3433fe2fa31426d2da17935be1b203057848ee1ece10d9afae1e7f3ca33492`. Actual guest `full-upgrade.h6wP1L3w` completed using that runtime inventory in synthetic main topology. This proves neither the actual laptop's state nor its enrolled routes.

## Real GUI and paired guest preparation

Real built-in OpenSSH enrolled both guest security-key handles with software-token v5 after separate visible GUI presence actions. The retained attempt is `root-upgrade-desktop-gui-20261103-token-two-presence-actions-v5`. Guest and QEMU exit 0, ACL restoration, and cleanup passed. The original host collection failure 69 remains preserved. A separate read-only adjudication records its overly strict cleanup parser failure. Both records retain `accepted:false`.

This software fixture proves neither PAP2 approval nor physical-key acceptance. Its v5 token fixes CTAP PIN-required encoding and requires independent user presence after PIN verification. The binary SHA256 is `6c10ebf182ecafdc0e4bff775d58d1402718e37a89bf2673b7ee8e96a93de0bb`.

A later paired phase1 run, `pair.28_cmnmm`, produced real public facts and exit 0 from both guest scripts. Its original host result remains exit 65: the parser wrongly required a marker at the start of a line despite the actual root-service journal prefix. Read-only revalidation accepted the same retained serial bytes and public-fact pins under the corrected strict parser. It left all original artifacts unchanged and retained `accepted:false`.

The revalidation artifact is `.privilege-build/root-upgrade-paired-lab-source-20261103-acceptance/phase1-read-only-revalidation.json`, SHA256 `a911e64c34951bf6924af40bcda44b32548f16f0ab15eafebe6f7444bbb1da7f`. It binds producer source `815be3cf3e8fccaabc9b7ee236dd14140442df7d` and parser source `2f1711956dd39752eeb1cecd081bc664ff47d038`. The parser source passed 260 mandatory lab tests with no skips and a clean Python gate. Earlier paired attempts that failed before public facts remain failed.

Full-feature phase2 uses current runtimes on both main and laptop guests. The captured legacy main Broker lacks PICV and cannot serve the new CLI before upgrade. The separate 13-case matrix covers legacy/current root upgrades; the paired fixture will cover the current CLI, PAP2, and jobs. No combined legacy paired-migration result is claimed.

The current paired test has booted, but startup failures still prevent feature acceptance. Actual paired PAP2 approval, positive committed-job upgrade refusal, generation-mismatch refusal, and higher-generation alignment remain open. Work on the expanded generation helper stopped after the owner raised duration concerns. Its eight unfinished tests are parked in `.privilege-build/deferred-generation-acceptance-20261103/`; the helper is not implemented. Physical acceptance, final matched release gates, and serialized participant installation also remain open.

## Installed state on November 4

At the November 4 checkpoint, both machines were enabled at policy epoch 1 and ran user release `20261104-privilege-c26b1cc701be`. Its manifest SHA256 is `6927d12af719d5d95aaafe088160df20a9f64eeb1132690011fe0df155604a94`. The installed broker, quiescer, seat binaries, and lifecycle helper have recorded hashes in the simplification plan's execution results.

The manual changes preserved each machine's policy, public enrollment, epoch file, and policy image byte-for-byte. Final idle restarts succeeded on both machines. A live committed sleep blocked restart with count one, while its original caller stayed connected and received exit zero. The test route is closed.

Ordinary `pkexec-queued /usr/bin/true` succeeded on main before deployment and after the final restart. Polkit enumerates 301 actions on main and 295 on the laptop. A new ordinary desktop password request on the laptop was not retested; its remote SSH prompt is not a substitute.

Root backups and actual deployment evidence remain under `/var/lib/omarchy-privilege-staging/simplification-20261104/` on each machine. The worktree retains the execution ledger and machine-state record. Existing personal keys and ordinary SSH masters were preserved. No automatic reboot is authorized.

## Preserve evidence and existing work

Preserve all proof archives, their committed hashes, and every collector's `accepted:false`. The manifest cannot detect malicious same-UID tampering before sealing. Do not replay uncertain commands or invent NotStarted outcomes.

The user's pre-existing untracked `privilege/native/build/` is outside this session's ownership. Live deployment changed only the reviewed feature artifacts described above. Preserve unrelated work and SSH sessions; no push or merge is part of this delivery.

The [active handoff](../handoff/2026-11-02-011241-direct-queued-proof-accepted.md) remains active. The [migration decisions](../../context/decisions.md) explain which completed plans were retired and which unfinished plans remain open.
