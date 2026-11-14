---
kind: handoff
status: "retired"
created: "2026-11-02"
created_at: "2026-11-02T01:12:41Z"
owner: "ntw"
branch: "ssh-seat-signing-design"
scope: "remote-privilege-approval"
worktree: "/mnt/work/worktrees/omarchy-auth-prompts/ssh-seat-signing-design"
base_commit: "982306a7b43d096fc28d775c78c94888e4164117"
supersedes: "2026-11-01-100130-native-direct-execution-next.md"
handoff_reason: "material_resume_change"
host: "codex"
---

# Bounded direct queued proof accepted; product integration remains

The installed Broker completed original-requester approval, execution, output binding and truthful durable settlement in isolated software-seat guests. This finishes the bounded direct queued proof. It does not finish the remote privilege product or authorize rollout.

## Agent Index

- Goal: Continue remote privilege integration from the accepted bounded software-seat proof.
- State: Five final-source guest collections have a requirement-by-requirement acceptance report and a committed archive hash manifest.
- Next: Address inbox/PICV, CLI, real SSH, onward and crash/reboot acceptance as separate work.
- Safety: No host-root action, live rollout or physical authentication occurred. Preserve all attempt archives and their hashes.

## Goal

The owner asked for small verified pieces until a genuine Broker-owned original-requester path proved approval, command execution, retained output and durable settlement in an isolated guest. The proof is bounded to disposable software-seat keys and reviewed guest policy.

## Done

Source commit `982306a7b43d096fc28d775c78c94888e4164117` is the common source for the five final guest cases. The [bounded proof report](../../proof/2026-11-01-direct-queued-software-seat-proof.md) gives the A–K decision and exact case paths. The companion SHA-256 manifest pins 5,440 files across all 25 attempt archives, plus the final gate logs and source-commit record.

The positive `/usr/bin/true` case finished with code 0 and two retained empty streams. The `/usr/bin/ls` case delivered exact nonempty stdout and stderr to the original requester, both EOF, and the expected native code 2. The guest's reviewed `AUTH_ADMIN` mapping and profile inventory were recovered read-only from the retained disk and matched by hash.

The owner-death and frontend-death precommit cases refused without a child and settled native authentication. The postcommit frontend-death case retained the same root `/usr/bin/sleep 10` child alive after the frontend's observed `SIGKILL` exit, then recorded its real exit and settled authentication. Root reports preserve Broker executable, listener and exclusive OutcomeStore OFD lock identity before and after each case.

Every collection file remains `accepted:false` by design. The acceptance decision lives in the proof report, after raw native ledger checks, independent ordinary review and explicit archive hashing. The committed manifest detects later changes; it cannot detect malicious same-UID host changes before it was written.

## Not Done

Inbox/PICV registration, ordinary CLI dispatch, real SSH transport, physical-key approval, onward route functionality, crash/reboot recovery and live deployment remain separate acceptance work. The user did not authorize a host-root or physical run. Do not infer these results from the bounded guest proof.

The proof report and hash manifest do not make the local UID1000-owned archive tree resistant to a malicious process with the same host permissions. Use the committed manifest as the reproducible baseline and keep that trust limit explicit.

## Failed approaches

Thirteen earlier attempt directories retain `collection:"failed"` and `accepted:false`. Some earlier complete collections did not satisfy the final same-source A–K set. The scratch checkpoint records each failure and corrective commit. Do not relabel old attempts or change their bytes to make a later run appear clean.

The ordinary evidence review first found no requirement-by-requirement decision, no durable archive hashes, an unbound output policy review and missing negative-gate pointers. The report, manifest and read-only disk recovery address those findings within the no-host-root scope.

## Decisions

The production Broker remains the only OutcomeStore owner. The original requester retains its two output writers and reads its own status; the separate checked frontend uses its parked role and cannot replace the owner. Preserve the native committed-before-child-release order and monotonic outcome publication.

Keep guest software-seat proof distinct from physical key or live product acceptance. Do not add a synthetic PICV success, dummy transport, public writer setter or weaker unsigned outcome to close later gaps.

## Current state

Work only in this worktree. The source tree was clean at `982306a` except the pre-existing untracked `privilege/native/build/`, which belongs to the user and must not be touched. This closure wave adds the proof report, archive manifest, gate source record and new handoff, and updates two plans.

No installed service, host-root configuration, physical key, live SSH, push or rollout changed in this proof wave.

## Verification

The final source native gate passed all 75 tests in each final guest collection. The frozen precommit source gate passed 3,745 Python tests with 171 skips plus JavaScript and shell checks before `982306a`; exact source hashes matched the resulting commit. A same-commit repository gate also passed 3,745 Python tests with 171 skips in 282.23 seconds, plus `make gate` with zero Ruff or basedpyright findings. Its final logs are listed below.

The archive manifest was generated and checked against all 5,440 files. The output guest's read-only recovered review hashes to `f88ce3967c27b5490bb28e79f80eb37efe2894201ac237ecaa8fcb011796bdec`; its inventory binds the `/usr/bin/ls` `AUTH_ADMIN` rule and profile review. The proof report records the exact chain and trust limit.

## Pointers

- `docs/proof/2026-11-01-direct-queued-software-seat-proof.md`
- `docs/proof/2026-11-01-direct-queued-attempts.sha256`
- `docs/proof/2026-11-01-final-source-commit.txt`
- `.privilege-build/resume-20261101-goal/checkpoint.txt`
- `.privilege-build/resume-20261101-goal/proof-acceptance.txt`
- `.privilege-build/resume-20261101-goal/final-source-make-gate.log`
- `.privilege-build/resume-20261101-goal/final-source-test-serial.log`
- `.privilege-build/direct-queued-attempts/true.79a2birz`
- `.privilege-build/direct-queued-attempts/output.79ateNJW`
- `.privilege-build/direct-queued-attempts/owner-precommit-loss.ywCANjGR`
- `.privilege-build/direct-queued-attempts/frontend-precommit-loss.VfIcvbfw`
- `.privilege-build/direct-queued-attempts/frontend-postcommit-loss.B072dl5h`

## Documentation after this checkpoint

The November 2 documentation migration promotes completed implementation into [remote privilege architecture](../../architecture/remote-privilege.md) and [seat-signing architecture](../../architecture/seat-signing.md). Seven completed plans are retired with a [decision record](../../context/decisions.md). Broader plans remain partial. The [current-state digest](../../context/current-state.md) and [intent map](../../context/intent-map.md) are the current reading path. This documentation change neither expands the accepted proof nor changes the source anchor above.

The owner then authorized the inbox and CLI integration build (now [remote privilege architecture](../../architecture/remote-privilege.md)). Its source includes genuine PICV, root-supervised controller/relay processes, bounded freshness, ordinary CLI dispatch, interactive entry, original-requester output, and detached status. Native gates pass; fresh runtime acceptance remains in progress. Continue from that plan and the current-state digest before using the older next-step list below. This later source work does not expand the five guests' accepted claims.

## Resume steps

1. Check this handoff, the committed proof report and manifest, and the final repository gate logs. Preserve every old archive and the user's untracked native build.
2. Select the next product gap explicitly. Inbox/PICV and CLI are needed before claiming complete remote privilege product readiness; real SSH, physical keys, onward and crash/reboot each need their own acceptance.
3. Keep implementation in small reviewed and gated pieces. Use fresh isolated guests for any new runtime claim. Never promote an uncertain native outcome to NotStarted or replay it.
