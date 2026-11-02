---
kind: context
status: active
owner: ntw
created: 2026-11-02
last_verified: 2026-11-02
---

# Current remote privilege integration state

The bounded Broker-owned direct command proof is accepted; the complete remote privilege product remains unfinished.

Work is on `ssh-seat-signing-design` in `/mnt/work/worktrees/omarchy-auth-prompts/ssh-seat-signing-design`. The frozen proof source is `982306a7b43d096fc28d775c78c94888e4164117`. Later documentation commits do not broaden its runtime claims.

## Completed source and bounded acceptance

The [remote privilege architecture](../architecture/remote-privilege.md) records direct ownership, output, authentication settlement, checked transport reuse, and lifecycle prerequisites. The [seat-signing architecture](../architecture/seat-signing.md) records the separate implemented SSH job/session service.

The [accepted proof report](../proof/2026-11-01-direct-queued-software-seat-proof.md) covers five same-source guests. Its retained gates passed 75 native tests per guest and 3,745 Python tests with 171 skips, plus JavaScript, shell, Ruff, and basedpyright checks. These results belong to that frozen source. The documentation migration ran no new source suite.

Earlier failed component guests remain failed. Their stdout-duplication problem is historical evidence, not the present direct-path blocker. The installed Broker now binds the original requester's output in the accepted bounded proof.

## Next integration and acceptance

The [inbox and CLI integration build](../plans/2026-11-02-inbox-cli-integration.md) now supplies source for native PICV registration, a supervised seat controller and relay, bounded freshness exchanges, ordinary CLI dispatch, interactive entry, the original-requester wrapper, and detached status. The default CLI uses the enrolled runtime and refuses missing root generation or unavailable transport. Native verification passed; full runtime acceptance remains open.

The install-preparation project run passed 3,908 Python tests with 171 skips in 278.66 seconds. JavaScript and shell tests also passed. Ruff and basedpyright passed. Native format, strict build, whole-project tidy, and all 85 CTests passed. Both language reviews found no remaining actionable production findings after corrections and rechecks. These source checks do not extend the five accepted guests' runtime claims.

A fresh isolated guest collected genuine production PICV registration. Native code refused release before verification. Controller readiness was lost after its retained SSH passenger died.

Its collector remains `accepted:false`. This bounded collection did not test PAP2 approval, privileged command output or exit status, or the installed Wayland UI. The integration plan retains its frozen source and evidence pointers.

The old lifecycle acceptance does not prove concurrent handoffs, crash/reboot, or committed-job replacement. Fresh production onboarding still needs prerequisite ordering. Full physical and release acceptance remain open. The [intent map](intent-map.md) retains these gaps in dependency order.

The six orphan advisories are resolved by links from the architecture index. Strict docgraph now reports no issues. Install preparation also added the missing `privilege-seat` launcher and its authentication-free `--version` query.

The inactive user release is `be628e7`, from clean snapshot `be628e7234cb8767140f0d55804c81dafa0e3e7d`. Its matching native candidate is `.privilege-build/install-final-20261102/candidate`, with manifest SHA256 `931c61f7ad88fb93787f4e3901286237691118354d2c01668dd71ea0ac3fe419`. The fresh candidate passed all 85 native tests. Main's active user release remains `df471d8`; privilege mode is `disabled`.

The owner chose to build and test the root upgrade path, then install the full feature. Existing root enrollment is version 2, and the current root installer supports only initial enrollment, not upgrades. Nothing has been activated. The [root upgrade design](../specs/2026-11-02-remote-privilege-root-upgrade-design.md) covers state preservation, the missing native lifecycle producers, and verified legacy adoption before deployment.

## Preserve evidence and existing work

Preserve all proof archives, their committed hashes, and every collector's `accepted:false`. The manifest cannot detect malicious same-UID tampering before sealing. Do not replay uncertain commands or invent NotStarted outcomes.

The user's pre-existing untracked `privilege/native/build/` is outside this session's ownership. Active host installations, services, root configuration, physical keys, and existing SSH sessions remain unchanged. Nothing was pushed or deployed.

The [active handoff](../handoff/2026-11-02-011241-direct-queued-proof-accepted.md) remains active. The [migration decisions](decisions.md) explain which completed plans were retired and which unfinished plans remain open.
