# BatchMode gate fix report

The SSH turn gate now stops a `BatchMode=yes` login before it registers a turn, checks a security key, or starts its watchdog. It prints `auth-turn: refusing a BatchMode ssh to <label>: it cannot prompt, open the connection with plain ssh first` and uses the existing PID/start-time-safe stop path.

`lib/ssh_args.py` recognizes `-o BatchMode=yes`, attached `-oBatchMode=yes`, case variants, and valid short-option clusters. It accepts SSH options before or after the destination, stops at the remote command, honors the first `BatchMode` setting, and preserves the `-G`, `-O`, `-V`, and `-Q` short circuits. `lib/gate.py` resolves explicit command-line BatchMode before its existing-turn or ancestor-turn escape so a nested noninteractive login cannot authenticate. A usable ControlMaster remains untouched. Resolved config `BatchMode yes` takes the same refusal path.

The tests cover both command-line forms, option/key case, first-setting behavior, remote-command text, short-circuit behavior, no turn/key read/watchdog, clear resolved and fallback labels, a nested existing turn, a live Unix ControlMaster, and config resolution.

Validation completed:

- RED: `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_ssh_args_batch.py tests/test_gate.py -k 'explicit_batch_mode or batch_mode_from_resolved_config'` failed with the missing parser and absent stop behavior.
- GREEN: the same focused set passed: 13 passed.
- Scoped tests: `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_gate.py tests/test_ssh_args_batch.py` passed: 42 passed.
- Project gate: `make gate` passed: Ruff clean; basedpyright reported 0 errors, 0 warnings, 0 notes.
- Uniform backstop: `bash /home/ntw/.codex/plugins/cache/agent-plugins-local/writing-python/0.3.0+local.9350fa27244a7001/skills/writing-python/resolve_gate.sh --run "$PWD"` passed: Ruff clean; basedpyright reported 0 errors, 0 warnings, 0 notes.

No real SSH, FIDO key operation, pkexec, machine configuration, install, restart, or production artifact build was run. The full suite remains for Task 6 after the parent’s review.
