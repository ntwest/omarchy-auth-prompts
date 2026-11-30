---
Kind: process
Status: active
---

# Agentic Docs workflow

## Agent Index
- **Kind:** process
- **Status:** active
- **Read when:** starting agentic-docs work, retrieving repo docs, checking doc
  lifecycle state, or updating agentic-docs-managed context.
- **Search terms:** agentic-docs rules, retrieval ladder, lifecycle semantics,
  context bootstrap, write safety.

## Retrieval — fallback ladder

Use in order; stop when results are found:

1. MCP `agentic_docs_search` / `agentic_docs_neighbors` — preferred (in-session, ranked).
2. `agentic-docs search` / `agentic-docs neighbors` via Bash — MCP absent, package installed.
3. `rg` over the tracked Markdown files — agentic-docs absent; read each hit's `## Agent Index`.

Empty-result rule: an empty `agentic_docs_search` result is not proof of absence.
Broaden with `rg` before concluding no doc exists. A truly empty index is a
build failure; check `agentic-docs status`.

## Context budget discipline

Keep tool output compact; load full bodies only when the decision or edit needs
them. Default ladder:

1. `agentic_docs_search(limit=3, view="compact")` — one targeted query; read
   path/title/status/score/caution before any body. `limit=3` is the shared
   default; widen only for inherently broad sweeps.
2. `agentic_docs_show(body_mode="agent_index+headings")` — orient on the Agent Index and
   section map with no prose body.
3. `agentic_docs_show(body_mode="section", heading=..., max_chars=4000)` — one named
   section under a char cap (or `rg -n` / `sed -n` once the file is known).
4. `agentic_docs_show(body_mode="full")` only when sectioned context is insufficient.

Reindex same-turn after editing indexed docs. This budget never overrides
required current-state, intent, or governance reads.

## Lifecycle semantics

Nodes carry `status` (draft → active → implemented → retired) and
`provenance`. Prefer active or implemented documents when looking for current guidance.

## Injected ground truth (authored, not synthesised)

- `docs/context/current-state.md` — operational digest: what matters now,
  in-flight work, risks.
- `docs/context/intent-map.md` — active/deferred/rejected bets; "do not build
  yet" items.
- `docs/context/decisions.md` — durable decisions with rationale. Append new
  entries; never rewrite a prior entry's own text or date. A reversed decision
  gets a new entry that marks the old one superseded and links to it, rather
  than deleting it. For a repo with enough decisions to want one governed doc
  per decision, use the `decision` kind instead (`docs/decisions/`, a
  `Supersedes / Superseded-by` section per doc).

## Commands

- `agentic-docs search <query> [--kind] [--status]` — ranked retrieval.
- `agentic-docs neighbors <path>` — inbound/outbound refs.
- `agentic-docs check [--advisory|--strict]` — integrity gate.
- `agentic-docs status` — health: node/edge/issue counts.
- `agentic-docs reindex` — rebuild after writes.

## Workflow skill routing

- Use `doc-retirer` for retirement, deletion, tombstones, supersession, and
  "what do we keep" decisions. For implemented specs, use its kind=spec profile.
- Use `doc-cleanup` only for mechanical cleanup: formatting, metadata
  normalization, generated detritus, empty folders, or exact duplicates.
- After `doc-cleanup` (and after `context-curator` when both run), ask the
  user a multiple-choice question about any retirement candidates the pass
  found: retire all listed, choose which, or skip for now. Run `doc-retirer`
  only on their answer. See its "Retirement offer after cleanup" section.
- After any Superpowers verification step: run doc-retirer if a spec was
  implemented and the user agrees, then context-curator, then
  `agentic-docs check --strict`, then emit a postflight manifest.

## Write-safety rules

- Preserve user changes. Never move or delete files you did not author this
  session without a git-clean check first.
- doc-retirer must run in an isolated worktree for write retirements.
- Invoke required Superpowers skills before task actions.
- Never promote raw agent memory to instruction without evidence.
- Every write must pass `agentic-docs check --strict` and reindex before it is
  retrievable truth.
