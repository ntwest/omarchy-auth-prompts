---
kind: research
status: retired
owner: ntw
created: 2026-11-07
last_verified: 2026-11-07
---

# Repeated SSH requests and post-PIN cancellation passed on main-to-Legion

> **Retired 2026-12-05.** This describes the privilege broker, seat signer or patched OpenSSH, whose source was removed in commit 9955e36. Links into `lib/`, `bin/`, `privilege/` and `ssh/seat-agent/` point at files that no longer exist; read them at commit 5b8b864. Seat SSH signing and remote approval now live in remote-approval: `/mnt/work/projects/remote-approval/docs/architecture/README.md`. Current state here: [the retirement plan](../../../plans/2026-11-29-legacy-privilege-retirement.md).

The final repaired main-to-Legion series cancelled a root request after PIN submission and completed a fresh approved request in the same shell. Both cleaned up their routes and authentication turns. Earlier tests reported a missing popup and ambiguous terminal successes; that history remains below and is not reinterpreted as success.

## Installed candidate and physical setup

Main ran user release `20261107-ordinary-ssh-a754a36`; the installed drift check returned an empty drift list. The owner confirmed availability at main with physical key 0407. Legion was the target. The initial queue and route list were empty, and main's local session was unlocked.

The installed user launcher was invoked explicitly as `/home/ntw/.local/bin/ssh`, since this agent's PATH selected `/usr/bin/ssh`. The first terminal login asked for a PIN in the PTY and was interrupted before completion. The successful login explicitly selected the installed graphical askpass and `SSH_ASKPASS_REQUIRE=force`. This tests the installed launcher, not arbitrary PATH configurations.

## Terminal results and user observations

Every root command was `/home/ntw/.local/bin/pkexec-queued /usr/bin/true`. The surviving Legion shell reported PID `52504` throughout.

| Marker | Intended case | Terminal result |
| --- | --- | --- |
| `OAP_CASE_1` | First approved root request, including cold checked-connection setup. | Exit 0; shell survived; queue empty. |
| `OAP_CASE_2` | Second approved root request in the same shell. | Exit 0; shell survived. |
| `OAP_CASE_3_CANCEL` | Cancel the root card. | Exit 69; shell survived; queue and route list empty. |
| `OAP_CASE_4_AFTER_CANCEL` | A distinct request following cancellation. | Exit 0; shell survived. |
| `OAP_CASE_5_CANCEL_AFTER_PIN` | Enter PIN, then cancel before hardware touch. | Exit 0; the intended cancellation case was not established. |

The owner clarified that after the first cancellation, the next request showed only a waiting notification. Touching the key dismissed it without the expected popup. The precise mapping of that observation to the last two terminal markers is uncertain. Preserve both the report and terminal results; zero alone does not independently prove visible approval or completed privileged execution in these disputed cases.

The owner also reported the wording “Remote process: not provided by the requester” on an earlier purple root card. The source wording now says “Remote process details unavailable.”

Live requests stopped after the missing-popup report. The owned SSH session was closed normally. The queue and route list were empty at shutdown. No installed code, service, PAM stack or policy changed during these tests.

## Confirmed source defects and separate unknowns

The installed candidate's pre-repair code accepted one PIN/cancel reply, then closed its listener when that reply returned. Claiming the PIN also removed the service's pending endpoint. During the subsequent hardware-touch wait, the QML card still sent cancellation to that closed endpoint. The Python controller remained blocked while it waited for the signing result. The source repair retains a request-bound cancellation path through signing.

This established a post-PIN cancellation defect in the pre-repair code. It did not establish why the owner saw no new popup on a subsequent request.

Quickshell logged a null-details binding error in `PrivilegeCard.qml:34` around card closure at 06:32:47, 06:33:22, 06:33:53, 06:34:15 and 06:34:39 EST. A new isolated Qt regression reproduced that error. Adding a null guard made the close-and-reopen transition pass with no stale PIN. This correction also does not establish the cause of the reported missing popup.

The native seat service logged `stage=13 error=2 exit=0` at 06:33:55 EST. That diagnostic is evidence of a failed PIN-claim stage, not a complete execution record. No new interpretation of uncertain command outcomes is asserted here.

## Isolated coverage and remaining acceptance

Eight new control-protocol cases use the real source listener, coordinator and client. They use fake transport and native-status boundaries. They cover repeated distinct requests and confirmed nonexecution followed by reuse. They also cover unknown/incomplete outcome retention, cold-open disconnect cleanup, idle-peer teardown, post-readiness disconnect retention and close ownership under a concurrent abort. They do not exercise the real hardware signer, live native status or the graphical popup.

Independent review found that the first cold-open test let the test process outlive listener teardown. A daemon server could otherwise disappear before cleaning up its opened route. The tightened test failed against the one-second join. The source now owns a non-daemon worker. It shuts down accepted sockets and joins the worker before teardown completes. The existing cold-open deadline can still delay that completion by up to 240 seconds. This is not immediate dialog cancellation.

A second review found a concurrent close race between cold-open completion and abort. A barrier reproduced two close requests for one open. Locked state transitions and a single close claim prevent duplicate teardown without holding a state lock during transport operations. Pending or failed closure is not reported as successful.

The Qt checks also verify that Cancel remains available after PIN submission enters the touch phase. That verifies the UI signal only; native enforcement needs its separate regression and installed acceptance.

At this initial checkpoint, the repair plan (retired 2026-11-14; now [ordinary-SSH architecture](../_archive/retired-privilege-20261201/architecture/ordinary-ssh.md)) kept native cancellation and physical acceptance open. Post-PIN cancellation passed in the final installed series below. Concurrent physical queue advancement, missing-popup reproduction, disconnect, expiry and locked-seat cases remain open. No unknown request may be replayed.

## Reviewed source verification

The native source retains a move-only PIN lease and its authenticated reply endpoint throughout signing. A composite guard latches a valid request-bound cancellation. The endpoint checks every retained peer, bounds work and peer lifetimes, and refuses approval when I/O or peer identity cannot be determined safely. Repeated PIN frames cannot supply another approval. PIN and reply buffers are wiped during cleanup.

The regression first reproduced approval after post-PIN cancellation. The repaired guard prevents that approval and permits a distinct fresh request afterward. Production receiver helpers also cover delayed frames and silent peers ahead of queued cancellation. They also cover peer expiry, closed descriptors and unavailable process identity. These are isolated native checks, not hardware acceptance.

The final reviewed source passed:

- `make gate`: Ruff clean; basedpyright reported zero errors, warnings and notes.
- `make test`: 4,467 Python tests passed, 187 skipped and five warnings. JavaScript models, shell tests and all 20 Qt checks passed.
- `make gate-privilege`: format, strict build, all 199 clang-tidy inputs and all 92 native tests passed.
- Independent Python and native reviews: no remaining actionable findings after focused rechecks.

An earlier full integration attempt exposed shared route IDs in the new parallel tests. Each case now has its own UUID route and removes only its validated test-owned lock. The final full run passed without native compiler contention. An earlier native lint result was also incomplete; the final parent-run gate is authoritative.

At this checkpoint, the verified source was not installed. A clean source commit and inactive candidate preceded the main-seat update below. These source results alone did not advance physical acceptance.

Local ignored evidence is retained under `.privilege-build/ordinary-ssh-acceptance-20261107/`: the failing/passing Qt logs and bounded card/service journal extracts. The API tool transcript retains terminal markers and owner observations. Source and installed candidate identity remain separate.

## Installed repair exposed cancellation propagation and maintenance recovery gaps

Release `452ff75` and the reviewed native seat service were installed on main. The owner saw a blue PIN card followed by a purple key-touch card and cancelled the purple card. The native signer recorded `stage=12 error=4 exit=0` at 09:38:16 EST. Error four is cancellation. The card closed, but the command did not return until interrupted. The same Legion shell, PID `159235`, survived.

The source trace found a separate propagation defect. When local approval failed before target commit, the sealed inbox helper stopped its local session but did not send the target cancellation. Commit `9b849bf` adds that exact cancellation. A local cleanup failure cannot skip it or replace the original card outcome. Failures after target approval remain uncertain and do not trigger another cancellation or execution.

At 09:41:38 EST, another session installed Aspell. The package's shared library matched the broad maintenance hook. The hook stopped the seat service, settled zero committed jobs, advanced main's epoch from two to three and removed the managed authority. The unit file remained present. Its absence from the loaded-unit listing was initially misreported as removal.

The recovery helper authenticated successfully but failed when it tried to settle through the removed authority again. The repaired helper verifies stock maintenance state, the root broker's closed admission and zero-job response, and the current policy and authentication records. It then retires that exact broker and verifies its process, cgroup, listener and terminal outcomes. A distinct completed-maintenance result prevents a second epoch advance. The hook now covers the measured authentication dependencies instead of every shared library; Aspell no longer matches.

## Main was restored without resetting its counter

The owner approved a manual restoration using the existing checked lifecycle operations. Main reached enabled generation three at 13:25 EST. Its identities, keys, reviewed policy image and command outcomes were retained. The first seat restart failed because the manual renderer added a newline to the strict inbox configuration. Removing only that newline brought the seat service up at 13:26 EST.

The original restoration artifacts and policy inputs remain in root-only storage at `/var/lib/omarchy-privilege-staging/maintenance-cancellation-repair.VdZqnCog`. The user release was then advanced to `9b849bf` on main and Legion, with empty drift on both.

Two later attempts stopped before a purple root request. `CANCEL-TOUCH-TEST` returned 69 after a cold connection failure. `CANCEL-ROOT-2` returned 69 after inbox registration refused. Neither result establishes successful root cancellation. Both owned SSH sessions were closed, and main's route list was empty.

Those attempts exposed invalid comparisons between a seat's generation and a target's generation. Commit `7d3bdba` keeps the inbox's target generation bound to the exact root-owned route and broker mapping. The local policy remains at generation three while Legion remains at generation two. The sealed helper also retains route, key and broker checks without equating these different counters.

That commit also distinguishes a known refusal before any route open from an uncertain transport failure. Only the former permits a fresh request through the same source listener. Uncertain opens and closes retain their unresolved state and cannot authorize replay. Local Polkit cards now keep the requested action visible below the title.

At the `7d3bdba` checkpoint, main and Legion selected that user release with empty drift. Main's loaded seat-service executable matched `1233757988b4af4ba88ac55509dd830dbd2cbf483946c169dbf07a052f37c984`; its sealed helper matched `efe59b3d5635fd32d84832e952ec9dfeaad457ceecbfba3e5fbeff85232111fb`. The prior pair is retained at `/var/lib/omarchy-privilege-staging/inbox-generation-repair.2OACgIYu`.

The final source checks for that checkpoint passed 4,483 Python tests, 187 skips and five existing warnings, plus JavaScript, shell and 20 Qt checks. The native gate passed all 199 clang-tidy inputs and 92 tests. Independent Python and native review found no remaining actionable issues in those changes. A separate completion-status correction and physical cancellation acceptance were still pending.

## Final post-PIN cancellation and fresh approval passed

Main then activated `29daf43`, with manifest SHA-256 `e31622b9f4a7680baec4bbc92cf45ec72ae9abd8cb96d20b080f416bd2977c92` and empty installed drift. Legion retained verified user release `7d3bdba` and policy generation two. Main retained policy generation three and the seat artifacts listed above. A checked SSH connection was opened separately before this final series. These cases therefore do not prove a fully cold setup-and-root-approval sequence.

The completion correction uses the existing live native requester proof when requester and target are the same machine. That proof verifies the target's current policy generation and durable submission. The source seat's counter is not used as the expected target generation. Signed challenge and answer bindings remain exact; a native-proof refusal yields unknown without an answer request. Different-requester routes retain explicit generation constraints.

Every command below used `/home/ntw/.local/bin/pkexec-queued /usr/bin/true` with the marker as an argument. The Legion shell stayed at PID `313908`.

| Command marker | Result | Observation and limit |
| --- | --- | --- |
| `CANCEL-ROOT-3` | Exit 69 in eight seconds. | The owner reported a purple card and thought cancellation preceded PIN submission. The exact phase remains uncertain. |
| `APPROVE-AFTER-CANCEL-4` | Exit 0 in twelve seconds. | A distinct approved request completed in the same shell. |
| `CANCEL-AFTER-PIN-5` | Exit 69 in thirteen seconds, without interruption. | At 14:07:25 EST the native service logged `stage=12 error=4 exit=0`, confirming cancellation in the hardware-signing stage after PIN claim. |
| `APPROVE-AFTER-PIN-CANCEL-6` | Exit 0 in twenty-two seconds. | A distinct fresh approval completed after that post-PIN cancellation. |

Main's native route list and authentication queue were empty after each case. Its seat service remained active as PID `2729288`. The owned SSH shell was closed normally after the last check. The preexisting ordinary SSH master was not closed or changed.

The owner separately confirmed that the earlier `CANCEL-TOUCH-TEST` cancelled a blue connection card. That earlier refusal is not a native root-cancellation result. It exposed the expected transport-error boundary that could kill the source listener; isolated regression tests now cover a fresh request after a proven pre-route refusal and refusal of reuse after an uncertain open.

Final verification passed `make gate`, 4,487 Python tests with 187 skips and five existing warnings, JavaScript and shell tests, and all 20 Qt checks. The last native gate passed format, strict build, all 199 tidy inputs and 92 tests. Independent reviews found no remaining actionable findings. Evidence logs include `status-generation-final-gate.log`, `status-generation-final-test.log` and `inbox-generation-native-verified.log` under the ignored evidence directory above.

This accepts post-PIN cancellation and fresh-request recovery for main-to-Legion with key 0407. Concurrent physical queue advancement, disconnect, expiry, a locked seat, other seats and the second key remain untested in this repaired runtime. The earlier missing-popup cause is not independently established.
