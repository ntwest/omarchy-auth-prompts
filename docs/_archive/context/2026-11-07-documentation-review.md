---
kind: context
status: active
owner: ntw
created: 2026-11-07
last_verified: 2026-11-07
---

# Documentation review and architecture migration scope

The coordinator already contains the principal architecture migration and working ordinary-SSH approval. This pass corrects stale entry points, promotes remaining local and SSH behavior, and separates implemented source from outstanding physical acceptance.

## Source selection preserves both checkouts

The primary checkout is master `363c859` with existing staged and unstaged owner work. Its October 31 architecture and roadmap describe an older checkpoint. The coordinator at `e8b9c3730e0aa0ee7bd331ae1ad29b1df45ad32f` includes master and is 828 commits ahead. It already contains four architecture documents, context documents and retirement decisions. Repeating the older migration would recreate obsolete work.

This pass uses isolated branch `docs/architecture-review-20261107`, based on that coordinator. The [decision log](../../context/decisions.md) retains prior promotion and retirement history. No primary-checkout files, live installation, service or authentication policy changed.

## Promotion and retention decisions

| Documents | Outcome | Reason and remaining work |
| --- | --- | --- |
| C1/C2 designs, implementation plans and fingerprint addendum | Behavior promoted to [local authentication architecture](../../architecture/local-authentication.md); originals retained. | Source and tests establish implementation. Plans lack metadata; specs also lack required review sections. Retirement remains incomplete until provenance is reconciled. |
| Ordinary-SSH design and implementation plan | Behavior promoted to [ordinary-SSH architecture](../../architecture/ordinary-ssh.md); originals retained. | The source and installed main-to-Legion success are established; repeated-request, cancellation and broader acceptance are incomplete. |
| Earlier seat-signing implementation and privilege/UI plans | Existing coordinator retirement decisions retained. | Already migrated; no duplicate retirement or deletion in this pass. |
| Dialog, contention, key-only and locked/remote investigations | Historical evidence retained; residual work recorded in the [intent map](../../context/intent-map.md). | Implemented mitigation does not close upstream, retry-policy, distribution or physical recovery questions. |
| Boot, key-manager and lock-screen proposals | Retained as separate work. | No boot implementation exists in this candidate. Lock-screen key/PIN and management-product requirements remain open. |

The [roadmap](../../../plans/README.md) supplies execution order. The [current-state digest](../../context/current-state.md) and [deployment architecture](../../architecture/remote-privilege-deployment.md) distinguish recorded installation from accepted physical routes. This review ran no new hardware acceptance tests.

## Governance work remains incomplete

The primary-checkout baseline reported 16 issues: six orphan advisories and ten stale warnings. The coordinator baseline indexed 41 documents and reported ten stale warnings, no errors, no orphan advisories and no legacy-unverified findings. Zero legacy findings do not establish complete coverage.

No `docgraph.toml` workflow exists. Default discovery omits some `plans/` and `machines/` material. A repository-wide legacy migration still needs explicit roots for `docs/`, `plans/`, `machines/`, `handoffs/`, component READMEs and the security-key skill, with generated/build directories excluded. Enable workflow and legacy checks before claiming full lifecycle coverage. Review the resulting findings before declaring historical statuses.

Do not fabricate old review approvals or refresh historical verification dates merely to clear warnings. Retain original physical-test records. Complete missing metadata and spec review provenance before any retirement that requires them.

## Migration manifest

- Worktree: `/mnt/work/worktrees/omarchy-auth-prompts/architecture-review-20261107`.
- Base: coordinator `e8b9c37`; the resulting commit is recorded in Git history on the review branch.
- Runbook: doc-migrator, doc-retirer and context-curator skills; no repository runbook was supplied.
- Status declarations: none. Retirements/deletions: none in this pass; earlier coordinator tombstones remain authoritative.
- Promotions: local authentication and ordinary SSH architecture.
- Context: current-state, intent-map and this review; decision log appended with the promotion scope.
- Unresolved owner choices: profile/PIN and recovery policy, older remote-session PAM alternatives, `system-auth`, second-key PIN placeholder, and private finding/report disposition. Sources remain linked from the intent map and roadmap.
- Final verification and independent review results are reported with the delivered change. Historical application test counts describe their recorded candidates, not this documentation pass.

## Precommit review and verification

- Two fresh reviewers checked implementation facts and backlog completeness. The factual review found three errors: an obsolete installed-release claim, missing local-route qualification for the queue, and omitted cleanup before target readiness. All three were corrected against the source. The backlog reviewer found no actionable gaps.
- `make gate` passed: Ruff clean; basedpyright reported zero errors, warnings and notes.
- The first `make test` run failed three tests because this isolated worktree lacked ignored pinned OpenSSH source and the reviewed crypto-helper bundle. Those inputs were copied from the coordinator without changing tracked code. All three targeted tests then passed.
- The complete `make test` rerun passed: 4,459 Python tests, 187 skips and five warnings, plus the JavaScript models, shell tests and all eighteen Qt checks. No live authentication or hardware acceptance ran.
- Strict docgraph verification retains ten existing stale warnings and no blocking errors. Repository-wide lifecycle coverage remains incomplete as described above.
