---
kind: research
status: retired
last_verified: 2026-11-01
---

# Direct queued command proof in an isolated guest

> **Retired 2026-12-05.** This describes the privilege broker, seat signer or patched OpenSSH, whose source was removed in commit 9955e36. Links into `lib/`, `bin/`, `privilege/` and `ssh/seat-agent/` point at files that no longer exist; read them at commit 5b8b864. Current state: [the retirement plan](../../../plans/2026-11-29-legacy-privilege-retirement.md).

Five fresh guests on source commit `982306a7b43d096fc28d775c78c94888e4164117` demonstrate a Broker-owned original-requester command path. The bounded software-seat proof covers approval, native execution, retained stdout and stderr, and durable outcome and authentication settlement. It does not certify a live rollout or physical approval.

## Agent Index

- Decision: Accept the bounded direct queued software-seat proof described here; retain every collector's `accepted:false` field because collection alone is never an acceptance decision.
- Evidence: Five final-source archives and the committed SHA-256 manifest `docs/proof/2026-11-01-direct-queued-attempts.sha256`, covering 5,440 archive files and three final gate records.
- Limit: The archive manifest detects later changes against this commit. It does not protect against a malicious process with the host user's permissions before the manifest was committed.
- Next: Keep inbox/PICV, CLI, real SSH, physical key, onward and crash/reboot acceptance separate from this result.

## Accepted cases and direct outcomes

| Case | Archive under `.privilege-build/direct-queued-attempts/` | Native result | Original requester or fault witness |
| --- | --- | --- | --- |
| Base command | `true.79a2birz` | `EXITED`, code 0; authentication `SETTLED` | Original leaf received terminal code 0 and EOF on two distinct empty streams. |
| Both output streams | `output.79ateNJW` | `EXITED`, code 2; authentication `SETTLED` | Original leaf read the exact present-path line on stdout, the exact absent-path diagnostic on stderr, and EOF on both. Code 2 is the reviewed command result. |
| Original owner dies before commit | `owner-precommit-loss.ywCANjGR` | `CANCELLED`, no child; authentication `SETTLED` | The checked frontend retained a target-signed `DENIED` result after the original leaf died during the real polkit wait. |
| Frontend dies before commit | `frontend-precommit-loss.VfIcvbfw` | `CANCELLED`, no child; authentication `SETTLED` | Root killed the pinned frontend with pidfd while polkit was stopped; the original leaf later exited during cleanup. |
| Frontend dies after commit | `frontend-postcommit-loss.B072dl5h` | `PREPARED` → `COMMITTED` → `EXITED`, code 0; authentication `PREPARED` → `AUTHENTICATING` → `SETTLED` | Root observed the exact UID 0 `/usr/bin/sleep 10` child alive after the pinned frontend had exited from pidfd `SIGKILL`. |

Each archive has `collection:"complete"`, `exit_code:0` and `accepted:false`. The coordinator decoded the untouched serial frames, then this audit checked the raw native records and their SHA-256 hashes. The manifest pins all 25 retained attempt archives, including 13 failed attempts whose `collection.json` files still say `accepted:false`. It also pins the final gate logs and source-commit record. The final manifest has SHA-256 `12d7a9569ed9501d78f3f1ad9c6def34710c0a7c07c49763acd87bfdbc61f9b6` before this commit.

## A–K acceptance decision

| Criterion | Decision and evidence |
| --- | --- |
| A. Isolated and frozen inputs | Pass within the local host trust boundary. Each guest used an authenticated read-only seed, disposable disks, no NIC, USB or host shares, and pre/post source, seed, candidate, provider and tool checks. The committed manifest now pins the retained archives. Same-UID host tampering before this commit is outside this evidence's detection. |
| B. Production Broker ownership | Pass. Each root report records the installed Broker's PID/start/executable, listener and exclusive OutcomeStore OFD lock before and after the case. No replacement owner was installed. |
| C. Original requester and controller | Pass. The Broker created the UID 1000 requester scope. The original leaf's PID/start/cgroup/pidfd and distinct stdout/stderr writer pipes were checked. A separate UID 1000 frontend stayed outside the scope on its registered, parked controller connection. |
| D. Bound wire path | Pass. The retained path used PIRQ/PIRA, PIRN/PIRD, PRAQ PREFLIGHT, PIRO/PIOS, PTXQ PREPARE and PIPB/PIPV with the same request, route, ticket and invocation binding. The frontend did not replace the original owner. |
| E. Software-seat authorization | Pass for the enrolled guest software keys. The target verified fresh SBP/SOB and PAP signatures; the original owner attached the shared authentication-turn OFD through TATQ. This is no physical key claim. |
| F. Ledger ordering | Pass. The raw durable ledger was `PREPARED` before the frontend read the challenge, `AUTHENTICATING` before polkit registration, and `SETTLED` only after the confirmed result. Native commit preceded child release. The raw records retain common request, owner, route, boot and profile bindings. |
| G. Base success | Pass. `/usr/bin/true` finished with native code 0, settled authentication, two retained empty streams and exact EOF. Empty output alone does not prove nonempty byte routing. |
| H. Both-stream output | Pass. The guest staged the root-only present and absent paths before enrollment. The reviewed `/usr/bin/ls` mapping and captured fixture are bound to the same profile and request. Exact stdout, stderr, EOF and native exit 2 matched the expected command result. |
| I. Original-owner status and output | Pass. The original leaf, rather than the frontend, read PIRW/PIRX status and both streams. Its receipt and terminal result agree with the target-signed result and root store bytes. The tests reject unknown-status substitution and replay. |
| J. Refusals and conservation | Pass for the bounded path. Native and Python negative tests cover sibling/copy-ticket/wrong-route/challenge/cgroup/descriptor refusals, result monotonicity and cleanup. The two precommit guests refused without a child; the postcommit guest retained a live root job after frontend death, then settled its actual exit. Onward functional acceptance remains separate. |
| K. Scope limit | Pass. No live service, host-root configuration, physical key, real SSH or deployment changed. Inbox/PICV, CLI, onward functionality and crash/reboot recovery remain unproved. |

## Reviewed output mapping recovered from the guest disk

The output archive's `data.qcow2` was converted read-only to scratch and inspected with `debugfs`. The guest's root-owned review file at `/var-lib/omarchy-privilege-staging/policy-reviews/main/f88ce3967c27b5490bb28e79f80eb37efe2894201ac237ecaa8fcb011796bdec.json` hashes to its filename. It records `complete_dependency_review:true`, `no_retained_authorization:true`, and reviewed mappings for `/usr/bin/true` and `/usr/bin/ls` under `org.freedesktop.policykit.exec`.

The same disk's policy inventory hashes to `52aaaba1efa8ad287b400fc5706c90c925cacb8ae7fce895a876215edd3f9e9d`. Its `1/51-omarchy-privilege-lab-output-proof.rules` record maps `/usr/bin/ls` to `polkit.Result.AUTH_ADMIN` and hashes to `6a8aceace1a6afb2b8f159d639ff86c461549e6d834afca8d6afa1627aea958f`. The profile manifest hashes to `aa520d3ff05c0af2820382d6bac5159939e82ccc1c32aa1a24d82c1f1d4a501f` and binds that inventory to review `f88ce3967c27b5490bb28e79f80eb37efe2894201ac237ecaa8fcb011796bdec`. The output report's root witness binds its fixture snapshots to the request and profile boot hash.

## Verification and evidence limits

The same-commit source gate passed 3,745 Python tests with 171 skips in 282.23 seconds, plus JavaScript and shell checks. The committed manifest pins both `.privilege-build/resume-20261101-goal/final-source-{make-gate,test-serial}.log` files and `docs/proof/2026-11-01-final-source-commit.txt`. That record matches the `source-commit` file in each final archive. Each final guest ran the native strict gate: all 75 native tests passed. Relevant native negative tests are in `tests/native/privilege/broker_test.cpp`, `broker_server_test.cpp`, and `queued_command_test.cpp`. Relevant Python negative tests are in `tests/test_privilege_direct_queued_{controller,coordinator,evidence,runtime}.py`. The postcommit report orders durable `COMMITTED` before a live root child. It then records frontend pidfd `SIGKILL`, observed frontend exit `-9`, the same child still live, and durable `EXITED`/`SETTLED`.

An independent ordinary review found four evidence issues. This report supplies the A–K decision, links the native and Python negative gates, and recovers the reviewed output mapping from the final output guest. Its request for host-root archive ownership conflicts with the no-host-root scope. The committed SHA-256 manifest gives a reproducible change check from this point; it makes no claim against a malicious same-UID host process before sealing.

The bound proof is a software-seat guest result. It does not establish complete remote privilege approval product readiness, physical signing, inbox/PICV activation, real SSH transport, onward route behavior, or crash/reboot settlement.
