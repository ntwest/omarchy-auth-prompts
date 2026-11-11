# Task 2 report

Implemented verified requester-binding capture and per-job SSH-agent relays.

## RED and GREEN evidence

RED: `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_seat_agent_wire.py` first failed collection because `seat_agent_wire` did not exist. After the first implementation pass, its negative-path assertions exposed fixture mistakes and AF_UNIX connection resets; the test run reported 5 passed and 6 failed. The corrected scoped run is green:

```text
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_seat_agent_wire.py
14 passed, 1 skipped in 0.42s
```

The opt-in compiled proof scope is green after adding the public test-fixture wrapper:

```text
OMARCHY_SEAT_AGENT_LAB=1 OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_seat_session_proof.py tests/test_seat_agent_wire.py
24 passed in 10.40s
```

The project gate is green:

```text
make gate
uvx ruff check: All checks passed!
uvx basedpyright: 0 errors, 0 warnings, 0 notes
```

## Changes

- Added `lib/seat_agent_wire.py`: private, owner-checked AF_UNIX listeners; bounded cancellable framed I/O; kernel credential and exact master process checks; full requester-pin and forwarding validation; a temporary empty stock agent for signature validation; and relay binding replay before every upstream connection.
- Added `tests/test_seat_agent_wire.py`: capture, malformed-frame, encoded-path, listener ownership, expiry, binding-replay, isolation, and bounded-close coverage. Its compiled proof test uses the genuine captured packet and private dummy-provider agent when the opt-in lab is enabled.
- Added `SessionLab.job()` as a typed public wrapper for the existing proof-agent factory. It changes no fixture behavior.

## Self-review

Listener cleanup records the created socket inode and unlinks only that inode. It rejects existing sockets, unsafe or symlinked parent directories, and replacement paths. Close uses one shared one-second join budget and closes every tracked socket so stalled peers cannot multiply cleanup time. Capture reports no identities after a verified bind and never forwards signing or malformed requests. Relays reject unverified, expired, or dead-master bindings before opening the upstream agent connection. No suppressions were added.

## Round 1 review fixes

The relay now reads and writes complete SSH-agent frames after binding replay. Both directions use the 262144-byte bound before forwarding any bytes, so an oversized request never reaches the target and an oversized target response never reaches the client. The isolated RED command was:

```text
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_seat_agent_wire.py -k 'oversized'
2 failed, 15 deselected
```

The corresponding GREEN command was:

```text
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_seat_agent_wire.py -k 'oversized'
2 passed, 15 deselected in 0.08s
```

The tests now also run two production relays against separate targets. They check that each target receives only its relay's binding and requests, then close one relay while the other continues. The opt-in compiled proof uses two separate private agents and confirms that closing one production relay does not interrupt the other:

```text
OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_seat_agent_wire.py
17 passed, 1 skipped in 0.54s

OMARCHY_SEAT_AGENT_LAB=1 OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_seat_session_proof.py tests/test_seat_agent_wire.py
27 passed in 10.63s

make gate
uvx ruff check: All checks passed!
uvx basedpyright: 0 errors, 0 warnings, 0 notes
```
