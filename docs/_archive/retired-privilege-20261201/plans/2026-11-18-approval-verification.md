---
kind: plan
status: retired
owner: ntw
created: 2026-11-18
last_verified: 2026-11-18
---

# Approval verification choice Implementation Plan

> **Retired 2026-12-05.** This describes the privilege broker, seat signer or patched OpenSSH, whose source was removed in commit 9955e36. Links into `lib/`, `bin/`, `privilege/` and `ssh/seat-agent/` point at files that no longer exist; read them at commit 5b8b864. Current state: [the retirement plan](../../../plans/2026-11-29-legacy-privilege-retirement.md).

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A target set to `touch` accepts a touch-only approval signature and still accepts a PIN signature, and its challenge names both enrolled classes while key choice stays off.

**Architecture:** The crypto helper gains an explicit verification mode and keeps today's five-argument verify command as PIN mode. The target reads `[privilege] approval` from the owner's shell config and passes that mode into the helper and into challenge issuance. Enrolled keys carry the mode class. Labels come from that enrollment, not from a compiled-in serial list. The seat tries the touch class without a PIN, then falls back to the PIN class on the same request.

**Tech Stack:** C (reviewed OpenSSH helper `privilege/crypto/approval-helper.c`), C++23 (`privilege/native/gate.sh`), `/usr/bin/python3` stdlib through `uv run --python /usr/bin/python3`.

**Spec:** [Target chooses PIN plus touch, or touch only](../specs/2026-11-18-approval-verification-design.md).

## Global Constraints

- The only touch value is the exact string `touch` under `[privilege] approval` in `/home/ntw/.config/omarchy/shell.toml`. `pin`, a missing key, a missing file, malformed TOML, and any other value mean PIN plus touch.
- The reader does not go through `security_key_pin_setting`. That function stays the local polkit reader.
- Approval purposes stay 4, 7, and 9. Application stays `ssh:ntw`. Both modes require user presence. PIN mode also requires user verification. Touch mode allows user verification to be present or absent.
- The helper's current five-argument verify command stays PIN mode. `--verification pin` is the same rule. `--verification touch` selects touch mode. Any other verification argument fails.
- Touch signing does not call `read_pin` and does not send a PIN to the provider.
- `seat_key_choice` stays the key-choice flag. A touch setting is what causes the v4 both-class challenge.
- An unset file keeps today's one-key v2 challenge.
- Displayed labels follow `valid_key_label`: 1 to 16 bytes, `0-9`, `A-Z`, `a-z`, `_`, and `-`. The compiled-in set `0406`, `0407`, `0408` is not an allowlist. The displayed-key cap becomes `Limits::maximum_allowed_keys` (8). A missing class means `pin`.
- Each route's allowed-key count stays equal to the displayed-key count.
- No physical key, no `ykman`, no `fido2-*`, no `ssh-keygen -K`, no install, no push, and no sshd reload. Tests use the dummy provider the crypto tests already drive.
- Do not edit the unrelated dirty SSH touch-only files or the diagram edits already in the tree.
- Do not commit unless the owner asks. The commit steps below are the task boundaries for when that ask exists.

## Agent Index

- Read when: implementing the approved touch-or-PIN approval proof.
- Evidence: the spec linked above, `privilege/crypto/approval-helper.c`, `privilege/native/broker.cpp`, and `lib/system_checks.py`.
- Remaining work: Tasks 1–4 are implemented on `plan/approval-verification`. The checkboxes below were left unchecked. Do not reimplement them. Live enrollment and install still wait for a separate ask.
- Boundary: source and tests. Live enrollment and install wait for a separate ask.

## Review Focus

- A shell file that is malformed, missing, or set to any string other than `touch` must keep PIN mode. Task 2 pins that.
- A touch-only signature against PIN mode must be refused, including the current five-argument verify command. Task 1 pins that.
- A displayed label outside `0406`, `0407`, and `0408` must load, and nine displayed keys must not. Task 3 pins that.
- `seat_key_choice` false and PIN mode must still issue a one-key v2 challenge. Task 4 pins that.
- A missed touch and a missing touch credential share helper stage 7, error -4, so this proof's fallback asks for the PIN in both cases. Task 4 pins that shared fallback.

---

### Task 1: Helper verification mode

**Files:**
- Modify: `privilege/crypto/approval-helper.c`
- Test: `tests/test_privilege_crypto.py`

**Interfaces:**
- Consumes: the existing verify argc-5 command and the sign argc-11 and argc-13 commands.
- Produces: verify argc 7 `--role <role> --purpose <purpose> --verification <touch|pin>`. Sign argc 13 is the argc-11 command plus `--verification <touch|pin>`. Sign argc 15 is the argc-13 diagnostic command plus that pair. Absent verification means PIN mode.

- [ ] **Step 1: Write the failing test**

Extend the flag matrix so each approval purpose `approval`, `approval-v2`, and `approval-v4` runs in both modes.

```python
def test_touch_mode_accepts_presence_without_verification():
    assert verify(mode="touch", options=()) == 0


def test_touch_mode_accepts_presence_and_verification():
    assert verify(mode="touch", options=("verify-required",)) == 0


def test_touch_mode_rejects_no_presence():
    assert verify(mode="touch", options=("no-touch-required",)) != 0


def test_pin_mode_rejects_presence_without_verification():
    assert verify(mode="pin", options=()) != 0
    assert verify(mode=None, options=()) != 0
```

`mode=None` calls the current five-argument verify command.

- [ ] **Step 2: Run the new tests and confirm they fail**

Run: `uv run --python /usr/bin/python3 pytest -q tests/test_privilege_crypto.py -k "touch_mode or pin_mode_rejects_presence" --basetemp=/tmp/approval-verification-pytest`

Expected: FAIL because the helper has no `--verification` argument.

- [ ] **Step 3: Implement the mode in `approval-helper.c`**

PIN mode keeps both `SSH_SK_USER_PRESENCE_REQD` and `SSH_SK_USER_VERIFICATION_REQD`. Touch mode requires presence and allows verification to be either set or clear. Touch signing skips `read_pin` and passes an empty PIN to `sshsig_signb`. Any verification argument other than `touch` or `pin` returns failure. The existing argc-5, argc-11, and argc-13 commands stay PIN mode.

- [ ] **Step 4: Run the flag tests and confirm they pass**

Run the same pytest command. Expected: PASS.

- [ ] **Step 5: Commit when the owner asks**

```bash
git add privilege/crypto/approval-helper.c tests/test_privilege_crypto.py
git commit -m "Let approval verification be touch or PIN"
```

### Task 2: Target reads the shell setting

**Files:**
- Modify: `lib/system_checks.py`
- Create: `privilege/native/approval_verification.hpp`
- Create: `privilege/native/approval_verification.cpp`
- Modify: `privilege/native/offline_verifier.cpp`
- Modify: `privilege/native/gate.sh`
- Test: `tests/test_system_checks.py` or the existing system-checks test module if one already covers `security_key_pin_setting`
- Test: `tests/native/privilege/approval_verification_test.cpp`

**Interfaces:**
- Consumes: Task 1's `--verification` argument.
- Produces: `approval_verification_setting(path: Path) -> Literal["pin", "touch"]`. `approval_verification_from_shell_toml(const std::filesystem::path &) -> ApprovalVerification`, with enumerators `pin` and `touch`. The production path is `/home/ntw/.config/omarchy/shell.toml`. `call_offline_helper` passes `--verification touch` only when that read returns `touch`.

- [ ] **Step 1: Write the failing Python test**

```python
def test_approval_setting_is_touch_only_for_the_exact_string(tmp_path: Path):
    path = tmp_path / "shell.toml"
    path.write_text('[privilege]\napproval = "touch"\n')
    assert approval_verification_setting(path) == "touch"
    path.write_text('[privilege]\napproval = "pin"\n')
    assert approval_verification_setting(path) == "pin"
    path.write_text('[privilege]\napproval = "off"\n')
    assert approval_verification_setting(path) == "pin"
    path.write_text("[privilege]\n")
    assert approval_verification_setting(path) == "pin"
    path.write_text("[\n")
    assert approval_verification_setting(path) == "pin"
    assert approval_verification_setting(tmp_path / "missing.toml") == "pin"
```

- [ ] **Step 2: Run it and confirm it fails**

Run: `uv run --python /usr/bin/python3 pytest -q tests/test_system_checks.py::test_approval_setting_is_touch_only_for_the_exact_string --basetemp=/tmp/approval-verification-pytest`

Expected: FAIL with the function missing. If that module name does not exist, add the test beside the existing `security_key_pin_setting` tests and use that file's name in the command.

- [ ] **Step 3: Implement the Python reader**

Add `approval_verification_setting` next to `security_key_pin_setting`. Use `tomllib`. Read `[privilege] approval`. Return `touch` only for the exact string. Return `pin` for every other outcome, including `OSError` and `ValueError`.

- [ ] **Step 4: Run the Python test and confirm it passes**

Expected: PASS.

- [ ] **Step 5: Write the failing native test**

Cover the same six inputs: exact `touch`, `pin`, another string, a table with no key, malformed text, and a missing file. Assert `ApprovalVerification::touch` for the first and `ApprovalVerification::pin` for the other five.

- [ ] **Step 6: Add the reader and the verifier argument**

`approval_verification_from_shell_toml` implements those six results. `call_offline_helper` in `offline_verifier.cpp` appends `--verification` and `touch` only for `ApprovalVerification::touch`. PIN mode keeps the current argv. Register the new test in `privilege/native/gate.sh` the same way the neighboring native tests are registered.

- [ ] **Step 7: Run the native test and confirm it passes**

Run: `cmake --build --preset gate --target approval_verification_test && ctest --preset gate -R approval_verification --output-on-failure`

Expected: PASS. If the gate preset uses a different target name, use the target `gate.sh` assigns to this test file.

- [ ] **Step 8: Commit when the owner asks**

```bash
git add lib/system_checks.py tests/test_system_checks.py privilege/native/approval_verification.hpp privilege/native/approval_verification.cpp privilege/native/offline_verifier.cpp privilege/native/gate.sh tests/native/privilege/approval_verification_test.cpp
git commit -m "Read the target approval setting from shell.toml"
```

### Task 3: Enrollment is the key list

**Files:**
- Modify: `privilege/native/broker.hpp`
- Modify: `privilege/native/broker.cpp`
- Modify: `privilege/native/seat_context_socket.cpp`
- Modify: `lib/privilege_enrollment_builder.py`
- Modify: `lib/privilege_popup.py`
- Modify: `lib/privilege_popup_verifier.py`
- Modify: `lib/privilege_popup_card_wire.py`
- Modify: `lib/privilege_entry_transport.py`
- Modify: `lib/privilege_cli.py`
- Modify: `lib/privilege_ssh_client.py`
- Modify: `lib/privilege_connection_cli.py`
- Modify: `lib/privilege_status_runtime.py`
- Test: `tests/native/privilege/policy_check_test.cpp`
- Test: the enrollment-builder test module that already renders owner keys

**Interfaces:**
- Consumes: `valid_key_label` and `Limits::maximum_allowed_keys`.
- Produces: `DisplayedHardwareKeyEnrollment::approval`, an enum `ApprovalFactor` with `pin` and `touch`, default `pin`. JSON field `approval` with those two strings. A missing field means `pin`. `valid_displayed_key_label` becomes `valid_key_label`. The displayed-key cap becomes 8. `OwnerSecurityKey.approval: Literal["pin", "touch"] = "pin"`. `KeyLabel` becomes a string that matches `valid_key_label`, and `_REQUIRED_OWNER_KEY_LABELS` goes away. Edge checks that compared a label with `{0406, 0407, 0408}` use the same label rule instead of reloading policy.

- [ ] **Step 1: Write the failing policy test**

A displayed label `0406-touch` with `"approval": "touch"` loads. Six displayed keys load. Nine displayed keys fail. A label with a space fails. A displayed key with no `approval` field loads as `pin`. An `approval` value of `off` fails.

- [ ] **Step 2: Run it and confirm it fails**

Run the policy check through the gate preset, filtered to the new test name. Expected: FAIL on the unknown label or the fourth key.

- [ ] **Step 3: Implement the policy and the edge checks**

Replace the trio and the cap of three in `displayed_keys_are_valid`. Parse optional `approval`. Keep `allowed_keys.size() == displayed.size()`. Update the listed Python modules so a well-formed label is accepted whether or not it is one of the three current serials. Existing fixtures that use `0406` stay valid sample data.

- [ ] **Step 4: Run the policy test and the enrollment-builder test and confirm they pass**

Expected: PASS. `make gate` is the Python check for the modules this task edits.

- [ ] **Step 5: Commit when the owner asks**

```bash
git add privilege/native/broker.hpp privilege/native/broker.cpp privilege/native/seat_context_socket.cpp lib/privilege_enrollment_builder.py lib/privilege_popup.py lib/privilege_popup_verifier.py lib/privilege_popup_card_wire.py lib/privilege_entry_transport.py lib/privilege_cli.py lib/privilege_ssh_client.py lib/privilege_connection_cli.py lib/privilege_status_runtime.py tests/native/privilege/policy_check_test.cpp
git commit -m "Take approval key labels from enrollment"
```

Add the enrollment test file to that commit if this task created or edited one.

### Task 4: Touch challenge, then PIN fallback

**Files:**
- Modify: `privilege/native/broker.cpp` (`onward_key_choice`, `onward_challenge_keys_match_route`)
- Modify: `privilege/native/seat_hardware_signer.cpp`
- Modify: `privilege/native/root_seat_admission_controller.cpp`
- Modify: `privilege/native/seat_popup_service.cpp`
- Test: `tests/native/privilege/root_seat_admission_controller_test.cpp`
- Test: the native test that already covers `onward_key_choice`

**Interfaces:**
- Consumes: `ApprovalVerification` from Task 2 and `ApprovalFactor` from Task 3. Task 1's touch sign command.
- Produces: `onward_key_choice(..., ApprovalVerification mode)`. `seat_key_choice == false` and `mode == pin` returns an empty allowed list, which stays a v2 one-key challenge. `seat_key_choice == false` and `mode == touch` returns the route's allowed keys as a v4 list. `onward_challenge_keys_match_route` accepts that v4 challenge without `seat_key_choice`. When `seat_key_choice` is true, today's key-choice behavior stays, including one PIN for the listed handles. For a touch v4 challenge the seat tries `ApprovalFactor::touch` handles with `--verification touch` and no PIN claim. A helper result of stage 7, error -4, then claims the PIN once and tries `ApprovalFactor::pin` with both flags. The same popup request moves from the touch phase to the PIN submit. It does not summon a second card.

- [ ] **Step 1: Write the failing issuance test**

`seat_key_choice` false and mode `pin` yields an empty allowed list. `seat_key_choice` false and mode `touch` yields the route's allowed keys and a v4 challenge the route matcher accepts. `seat_key_choice` true and mode `pin` keeps the current v4 list.

- [ ] **Step 2: Run it and confirm it fails**

Expected: FAIL because touch mode still returns an empty allowed list while key choice is off.

- [ ] **Step 3: Implement issuance**

Pass the shell-setting mode into `onward_key_choice`. Do not turn `seat_key_choice` on. Do not append bytes to a v2 challenge frame.

- [ ] **Step 4: Write the failing seat test**

A touch v4 challenge with a touch-class credential signs without `claim_pin`. The same challenge with only a PIN-class credential, or a touch try that returns stage 7 error -4, calls `claim_pin` once and signs the PIN class. PIN mode refuses a touch-only signature. A second popup summon does not happen.

- [ ] **Step 5: Run it and confirm it fails**

Expected: FAIL because `sign_approval` claims the PIN before any try.

- [ ] **Step 6: Implement the seat order and the card move**

Move the PIN claim to the fallback. Touch tries use Task 1's touch sign command. The open card updates in place.

- [ ] **Step 7: Run the native gate**

Run: `privilege/native/gate.sh all`

Expected: the new tests pass, and the existing key-choice tests still pass.

- [ ] **Step 8: Commit when the owner asks**

```bash
git add privilege/native/broker.cpp privilege/native/seat_hardware_signer.cpp privilege/native/root_seat_admission_controller.cpp privilege/native/seat_popup_service.cpp tests/native/privilege/root_seat_admission_controller_test.cpp
git commit -m "Sign touch approval first and fall back to the PIN"
```

## Self-review

The spec's setting, helper flags, offline verifier, enrollment class, label cap, v4 touch challenge, seat order, card fallback, and dummy-provider tests each have a task. Live enrollment, install, PAM, and `[polkit] security-key-pin` have no task. The old-seat case is covered by leaving the file unset, which Task 4 keeps on the one-key challenge. Setting `touch` before the new seat is installed is outside this proof. The rollout in the spec still says to install the seat and the verifier together, and this plan does not install either.
