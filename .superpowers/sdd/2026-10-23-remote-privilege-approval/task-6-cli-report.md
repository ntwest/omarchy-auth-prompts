<!-- docgraph: ignore -->
# Task 6 CLI checkpoint

The CLI now parses bounded privilege-seat requests and dispatches only through an injected broker client. It has no production transport and cannot fall back to local `pkexec`.

## Scope

`lib/privilege_cli.py` defines typed requests for `open`, `run`, `launch`, `list`, `status`, and `close`. It requires enrolled machines and keys, finite route and approval TTLs, and a nonempty ordered command after `--`. It keeps `--replace` explicit for a selected-key change. `list` and `status` each submit only their parsed request.

The parser rejects unknown or self targets, duplicate control options, unsupported options, invalid request identifiers, NUL arguments, oversized commands, and non-absolute executables. `run` validates its displayable `pkexec` command before a future client can submit it. `launch` always reports `attach_existing=False`.

`dispatch` calls its supplied client once. A `ScopeRefused` response remains a refusal. `main` parses its optional argv and returns 64 because no production broker client is configured. It does not open SSH, invoke a local command, or call `pkexec`.

## Tests and verification

RED: before this module existed, `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_cli.py` failed 13 contracts with `ModuleNotFoundError: No module named 'privilege_cli'`.

GREEN:

- `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_cli.py` returned `24 passed in 0.04s`.
- `make gate` ran `uv sync --quiet`, Ruff, and basedpyright. Ruff reported `All checks passed!`; basedpyright reported `0 errors, 0 warnings, 0 notes`.

The focused tests cover explicit key replacement, no attachment of an existing agent, exact ordered argv, inspection without a resubmission, remote-refusal preservation, TTL bounds, unknown and self target rejection, empty commands, and a fail-closed default `main`.

## Limits

This is a source-only parser and dispatch seam. It does not implement SSH or broker RPC, start a process, access a security key, change Polkit, or change any live SSH or machine configuration. The native broker and transport workers own later integration.
