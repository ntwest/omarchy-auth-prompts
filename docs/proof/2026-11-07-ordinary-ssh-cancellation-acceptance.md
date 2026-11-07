---
kind: research
status: partial
owner: ntw
created: 2026-11-07
last_verified: 2026-11-07
---

# Repeated SSH requests worked; cancellation acceptance remains open

Two root requests completed in one ordinary SSH session. A cancelled card returned status 69, and later requests returned zero. The owner reported a missing approval popup after cancellation. Those later terminal successes do not establish correct approval presentation or successful cancellation recovery.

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

The [repair plan](../plans/2026-11-07-post-pin-cancellation.md) owns native cancellation work and review. Concurrent physical queue advancement, cancellation after PIN before touch, missing-popup reproduction, disconnect, expiry and locked-seat cases remain open. No unknown request may be replayed.

## Reviewed source verification

The native source retains a move-only PIN lease and its authenticated reply endpoint throughout signing. A composite guard latches a valid request-bound cancellation. The endpoint checks every retained peer, bounds work and peer lifetimes, and refuses approval when I/O or peer identity cannot be determined safely. Repeated PIN frames cannot supply another approval. PIN and reply buffers are wiped during cleanup.

The regression first reproduced approval after post-PIN cancellation. The repaired guard prevents that approval and permits a distinct fresh request afterward. Production receiver helpers also cover delayed frames and silent peers ahead of queued cancellation. They also cover peer expiry, closed descriptors and unavailable process identity. These are isolated native checks, not hardware acceptance.

The final reviewed source passed:

- `make gate`: Ruff clean; basedpyright reported zero errors, warnings and notes.
- `make test`: 4,467 Python tests passed, 187 skipped and five warnings. JavaScript models, shell tests and all 20 Qt checks passed.
- `make gate-privilege`: format, strict build, all 199 clang-tidy inputs and all 92 native tests passed.
- Independent Python and native reviews: no remaining actionable findings after focused rechecks.

An earlier full integration attempt exposed shared route IDs in the new parallel tests. Each case now has its own UUID route and removes only its validated test-owned lock. The final full run passed without native compiler contention. An earlier native lint result was also incomplete; the final parent-run gate is authoritative.

The verified source is not installed. A clean source commit and inactive candidate precede any decision to replace the running main-seat service or reload the prompt UI. No physical acceptance claim is advanced by these source results.

Local ignored evidence is retained under `.privilege-build/ordinary-ssh-acceptance-20261107/`: the failing/passing Qt logs and bounded card/service journal extracts. The API tool transcript retains terminal markers and owner observations. Source and installed candidate identity remain separate.
