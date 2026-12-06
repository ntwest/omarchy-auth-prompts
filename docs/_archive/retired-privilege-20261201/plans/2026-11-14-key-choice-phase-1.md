---
kind: plan
status: retired
owner: ntw
created: "2026-11-14"
last_verified: "2026-11-14"
---

# Key choice at signing time, Phase 1 Implementation Plan

> **Retired 2026-12-05.** This describes the privilege broker, seat signer or patched OpenSSH, whose source was removed in commit 9955e36. Links into `lib/`, `bin/`, `privilege/` and `ssh/seat-agent/` point at files that no longer exist; read them at commit 5b8b864. Seat SSH signing and remote approval now live in remote-approval: `/mnt/work/projects/remote-approval/docs/architecture/README.md`. Current state here: [the retirement plan](../../../plans/2026-11-29-legacy-privilege-retirement.md).

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A route flagged `seat_key_choice` issues onward protocol v4 challenges that name every allowed key, the seat signs with whichever listed key the one plugged-in device holds, and target, launcher and seat check membership instead of equality.

**Architecture:** v4 reuses the in-memory onward types `ChallengeV2` and `ApprovalRecordV2`, discriminated by `protocol_version` 2 or 4, so the 25 native transport files keep carrying frames unchanged; only code that reads a key changes. An empty `selected_key` in a v4 challenge makes every unmigrated key reader fail closed. The lease keeps its single key: it still picks the SSH master mapping and the inbox controller, and becomes the signed `hint_key` the seat tries first. The seat signer loops over the listed handles with the existing helper, one run per handle, under one mutex, one PIN claim and one authentication turn.

**Tech Stack:** C++23 (clang, CMake, ctest, clang-tidy via `privilege/native/gate.sh`), the reviewed OpenSSH 10.6p1 helper (`privilege/crypto/approval-helper.c`), `/usr/bin/python3` stdlib (pytest, ruff, basedpyright), QML/JS card (`node`, Qt quick tests).

**Spec:** [Vendor-neutral key identification design](../specs/2026-11-14-vendor-neutral-key-identification-design.md), Phase 1 only. Phase 2 (touch-to-choose, `authenticatorSelection`, device identity with AAGUID) and Phase 3 (`security-key-present`, serial and `plugged_key` removal) are out of scope.

**Status on 2026-11-16.** Phase 1 behavior is in source and unit tests.

It is not installed.

`seat_key_choice` is off on every host.

The built behavior is in the [remote privilege architecture](../_archive/retired-privilege-20261201/architecture/remote-privilege.md).

The task boxes below are still open.

Do not read them as a claim that source has no v4 path.

Do not read them as a claim that rollout is finished.

Task 14, the owner rollout, has not been done.

Its checklist still compares against release `9122e4b`.

Main's user release, and the last recorded root and user release on Legion, basement and Asus, remain `1343a9f`.

Main's root seat was replaced on 2026-11-16 from source `7838fd7`.

That replacement is recorded in the [deployment architecture](../_archive/retired-privilege-20261201/architecture/remote-privilege-deployment.md).

This note is not a new verification of the task boxes below.

## Global Constraints

- Load `skills/security-keys/SKILL.md` first. Never run `ykman`, `fido2-*`, `ssh`, `ssh-keygen -K` or any libfido2 tool while a `pkexec` may be waiting. No task runs hardware, `pkexec`, `install.py install` or a root install; the rollout stops for the owner.
- Before every commit: `make gate` and `make test` pass. Tasks that touch `privilege/native/` or `privilege/crypto/` also pass `privilege/native/gate.sh all`.
- Runtime Python is `/usr/bin/python3`, stdlib only. Never call a helper through a bare `python3`.
- Tests never open real devices (`lib/keys.py:55-61`). Sysfs is read only from a test-owned fake tree.
- No new libfido2 code. The seat retries by running the existing helper again with another `--handle`.
- No secrets in logs: no handle, credential ID, client data or PIN. Key labels and stage numbers may be logged.
- v1 and v2 records keep their bytes and meaning. A v2 card renders exactly as before.
- A route allows at most 8 keys (`Limits::maximum_allowed_keys = 8`). Each listed key is 1 to 512 non-NUL bytes. Each card label is 1 to 16 bytes of `[0-9A-Za-z_-]`.
- v4 wire: protocol version 4, challenge purpose byte 8, namespace `omarchy-privilege-challenge-v4`; approval purpose byte 9, namespace `omarchy-privilege-approval-v4`, magic `PAP\x04`. Purpose 5 stays reserved for status.
- `allowed_keys` is strictly ascending by bytewise lexicographic order (a proper prefix sorts first), duplicate-free, 1 to 8 entries. It is never derived from the plugged-in key.
- `OMARCHY_PRIVILEGE_SSH_KEY` only narrows the list to one member of the route's set. An unknown label refuses.
- The policy flag is `"seat_key_choice": true` in a target's route entry. It may appear in a machine's policy only after that machine runs a broker that parses it.
- Commits use the repository's `area: summary` style and end with the session's attribution line.

## Review Focus

1. **Policy order is not sorted order.** `lib/privilege_enrollment_builder.py:407` renders `allowed_keys` in label order (0406, 0407), not fingerprint order. The target must sort, and the seat must compare as a sorted set. Test owner: Task 6 and Task 8.
2. **A v4 challenge reaches code that still reads `selected_key`.** It must refuse; it must never treat the empty key as a wildcard. Test owner: Task 6 (`job_key_is_usable`) and Task 10 (`SeatControllerV2` refuses).
3. **The helper exits non-zero with no diagnostic record.** This happens on a crash or `exec` failure. The seat must stop, not try the next handle. Test owner: Task 9.
4. **A flagged route with more than 8 allowed keys, or a label the card cannot show.** The target refuses to issue; it never truncates. Test owner: Task 6.
5. **An old client's open frame without the key-scope byte.** A new broker treats it as the full route set; a malformed trailing byte refuses. Test owner: Task 5.

---

## File map

| Area | Files | Installed as |
| --- | --- | --- |
| Wire contract | `privilege/protocol-v4.json` (new, source and tests only) | not installed |
| Python codecs | `lib/privilege_protocol_v2.py`, `lib/privilege_protocol.py` | user release, and bundled into root `privilege-inbox-approval` and `privilege-scoped-relay` |
| Native codecs | `privilege/native/types.hpp`, `protocol.{hpp,cpp}` | root native binaries |
| Reviewed helper | `privilege/crypto/approval-helper.c`, `privilege/lab/reviewed-artifacts.lock.json` | root crypto helpers |
| Policy, lease, target | `broker.{hpp,cpp}`, `broker_wire.cpp`, `broker_server.{hpp,cpp}`, `current_policy_witness.{hpp,cpp}`, `launcher.{hpp,cpp}`, `offline_verifier.cpp`, `target_exchange_wire.cpp` | root native |
| Seat | `seat_popup_request_verifier.cpp`, `seat_challenge_verifier.cpp`, `seat_inbox_controller_{main,runtime}.cpp`, `popup_admission.{hpp,cpp}`, `seat_popup_service.cpp`, `seat_context_socket.cpp`, `seat_hardware_signer.{hpp,cpp}`, `root_seat_admission_controller.{hpp,cpp}`, `seat_fido_census.{hpp,cpp}` (new) | root native |
| Python seat path | `lib/privilege_challenge_v2.py`, `privilege_inbox_approval_entry.py`, `privilege_root_seat_controller.py`, `privilege_seat_approval_session.py`, `privilege_inbox_dispatch.py`, `privilege_inbox_helper_entry.py`, `privilege_seat_admission_wire.py`, `privilege_seat_admission_client.py`, `privilege_popup_card_wire.py`, `privilege_popup_context_socket.py`, `privilege_popup_verifier.py`, `privilege_popup_verifier_entry.py`, `privilege_seat_v2.py`, `privilege_inbox_freshness_wire.py`, `privilege_direct_queued_controller.py` | root bundles `privilege-inbox-approval`, `privilege-popup-verify` |
| Requester Python | `lib/privilege_route_client.py`, `privilege_client.py`, `privilege_cli.py`, `privilege_cli_runtime.py`, `privilege_remote_broker.py`, `privilege_ssh_client.py` | user release; `privilege_route_client` also feeds root relays |
| Card | `ssh-askpass/plugin/PrivilegeModel.js`, `test-privilege-model.js`, `tests/fixtures/auth-card/tst_auth_card.qml` | user release |

v4 lives in `lib/privilege_protocol_v2.py` rather than a new module. The root bundle builders (`privilege/packaging/build-inbox-approval.py`, `build-scoped-relay.py`) refuse imports outside their fixed module lists, and both already list `privilege_protocol_v2`.

---

### Task 1: v4 wire contract and Python codec

User release and root bundles (Python only). Nothing issues v4 yet.

**Files:**
- Create: `privilege/protocol-v4.json`
- Modify: `lib/privilege_protocol_v2.py:27-88, 211-253, 272-449`, `lib/privilege_protocol.py:37-89`
- Test: `tests/test_privilege_protocol_v2.py`

**Interfaces:**
- Produces (Python):
  - `ChallengeV2` gains `allowed_keys: tuple[bytes, ...] = ()` and `hint_key: bytes = b""`. A v2 value has `selected_key` set and both new fields empty. A v4 value has `selected_key == b""`, `allowed_keys` valid, and `hint_key in allowed_keys`.
  - `SignaturePurposeV2.CHALLENGE_V4 = 8`, `APPROVAL_V4 = 9`; `.namespace` returns the v4 namespaces.
  - `BrokerPurpose.CHALLENGE_V4 = 8` in `privilege_protocol.py`, with `helper_label == "challenge-v4"`.
  - `ApprovalRecordV2.protocol_version` is 2 or 4. Its `selected_key` field holds `used_key` in v4.
  - `encode_challenge_v2` and `decode_challenge_v2` accept both versions and dispatch on the version.
  - `approval_record_v2_for_challenge(challenge)` stays v2-only and raises `ProtocolV2Error` for v4.
  - `approval_record_for_onward_challenge(challenge: ChallengeV2, key: bytes) -> ApprovalRecordV2`. For v2 the key must equal `selected_key`. For v4 the key must be in `allowed_keys`.
  - `onward_challenge_digest(challenge: ChallengeV2) -> bytes` returns SHA-256 of the framed challenge.
  - `validate_allowed_keys(keys: tuple[bytes, ...]) -> None` raises `ProtocolV2Error`.
  - `key_set_fingerprint(keys: tuple[bytes, ...]) -> bytes` returns 50 ASCII bytes.
  - `is_challenge_v4(challenge: ChallengeV2) -> bool`.
  - `valid_key_label(label: bytes) -> bool`: true iff the label is 1 to 16 bytes of `[0-9A-Za-z_-]`. This is the one label rule. Tasks 8 and 9 use the native copy; Task 11 mirrors it in the popup-verify bundle and Task 12 in JS, each tested against the same `key_labels` vectors.

Key-set fingerprint, the one algorithm the signatures do not fix:

```text
preimage = b"omarchy-privilege-key-set-v1" + b"\x00" + u32be(len(keys))
           + concat(u32be(len(k)) + k for k in keys)      # keys already validated and sorted
fingerprint = b"SHA256:" + base64.b64encode(sha256(preimage)).rstrip(b"=")   # 7 + 43 = 50 bytes
```

Test helpers this task defines in `tests/test_privilege_protocol_v2.py`:
- `_KEY_0406 = b"SHA256:fixture-0406"` and `_KEY_0407 = b"SHA256:fixture-0407"`.
- `_challenge_v4(**changes) -> ChallengeV2`: the existing `_challenge()` fixture (:43-72) with `protocol_version=4`, `purpose=SignaturePurposeV2.CHALLENGE_V4`, `selected_key=b""`, `allowed_keys=(_KEY_0406, _KEY_0407)` and `hint_key=_KEY_0407`, then `dataclasses.replace(..., **changes)`.
- `_schema_v4() -> dict`: reads `privilege/protocol-v4.json` the way `_schema()` (:83-91) reads v2.
- `_apply(vector: dict) -> bytes`: starts from the golden challenge frame and applies `operation` `replace` (write `value_hex` at `offset`), `append` or `truncate` (drop `offset` bytes from the end), the semantics of `seat_controller_role_record.negative_vectors` in `protocol-v2.json`.
- `_mutate(rng: random.Random, frame: bytes) -> bytes`: replaces one byte at a random offset with a different random byte.

- [ ] **Step 1: Write the failing structural tests.** They need no JSON yet.

```python
def test_v4_challenge_round_trips() -> None:
    challenge = _challenge_v4()
    assert decode_challenge_v2(encode_challenge_v2(challenge)) == challenge


def test_v4_approval_record_names_the_used_key() -> None:
    record = approval_record_for_onward_challenge(_challenge_v4(), _KEY_0406)
    assert record.protocol_version == 4 and record.selected_key == _KEY_0406
    assert decode_approval_record_v2(encode_approval_record_v2(record)) == record
    assert encode_approval_record_v2(record)[:4] == b"PAP\x04"
    with pytest.raises(ProtocolV2Error):
        approval_record_for_onward_challenge(_challenge_v4(), b"SHA256:other")


@pytest.mark.parametrize(
    "keys",
    [
        (),  # empty
        (_KEY_0407, _KEY_0406),  # unsorted
        (_KEY_0406, _KEY_0406),  # duplicate
        tuple(b"SHA256:k%d" % i for i in range(9)),  # nine keys
        (b"",),  # empty key
        (b"x" * 513,),  # oversized key
        (b"SHA256:fix\x00ture",),  # NUL inside a key
    ],
)
def test_v4_refuses_invalid_allowed_keys(keys) -> None:
    with pytest.raises(ProtocolV2Error):
        encode_challenge_v2(
            _challenge_v4(allowed_keys=keys, hint_key=keys[0] if keys else b"")
        )


def test_v4_refuses_hint_not_listed() -> None:
    with pytest.raises(ProtocolV2Error):
        encode_challenge_v2(_challenge_v4(hint_key=b"SHA256:other"))


def test_cross_version_refuses_v4_under_v2_and_v2_under_v4() -> None:
    v4_record = encode_approval_record_v2(
        approval_record_for_onward_challenge(_challenge_v4(), _KEY_0406)
    )
    v2_record = encode_approval_record_v2(
        approval_record_v2_for_challenge(_challenge())
    )
    with pytest.raises(ProtocolV2Error):
        decode_approval_record_v2(
            b"PAP\x02" + v4_record[4:]
        )  # version field still says 4
    with pytest.raises(ProtocolV2Error):
        decode_approval_record_v2(
            b"PAP\x04" + v2_record[4:]
        )  # version field still says 2
    with pytest.raises(ProtocolV2Error):
        approval_record_v2_for_challenge(_challenge_v4())
    v4_frame = encode_challenge_v2(_challenge_v4())
    v2_frame = encode_challenge_v2(_challenge())
    with pytest.raises(ProtocolV2Error):
        decode_challenge_v2(
            v4_frame[:8] + b"\x06" + v4_frame[9:]
        )  # purpose 6 under version 4
    with pytest.raises(ProtocolV2Error):
        decode_challenge_v2(
            v2_frame[:4] + (4).to_bytes(4, "big") + v2_frame[8:]
        )  # v2 body under version 4


def test_key_set_fingerprint_shape_and_order() -> None:
    value = key_set_fingerprint((_KEY_0406, _KEY_0407))
    assert len(value) == 50 and value.startswith(b"SHA256:")
    with pytest.raises(ProtocolV2Error):
        key_set_fingerprint((_KEY_0407, _KEY_0406))


@pytest.mark.parametrize("label", [b"0406", b"A_b-9", b"abcdefghijklmnop"])
def test_valid_key_label_accepts(label) -> None:
    assert valid_key_label(label)


@pytest.mark.parametrize(
    "label",
    [
        b"",
        b"abcdefghijklmnopq",
        b"04 06",
        b"04.06",
        b"04/06",
        b"0406\x00",
        "é".encode(),
    ],
)
def test_valid_key_label_refuses(label) -> None:
    assert not valid_key_label(label)
```

The frame offsets follow the layout in `protocol-v2.json`: a u32 payload length, then the u32 version at offset 4, then the purpose byte at offset 8.

- [ ] **Step 2: Run** `uv run --python /usr/bin/python3 pytest -q tests/test_privilege_protocol_v2.py -k "v4 or cross_version or key_set or key_label"`. Expected: FAIL at import or attribute.

- [ ] **Step 3: Implement** the Interfaces in `lib/privilege_protocol_v2.py`, and `BrokerPurpose.CHALLENGE_V4` in `lib/privilege_protocol.py`. `_validate_challenge` (:211-241) branches on the version. The decoder rejects a v2 frame with non-empty v4 fields and a v4 frame with a `selected_key`.

- [ ] **Step 4: Run** the Step 2 command and the whole `tests/test_privilege_protocol_v2.py`. Expected: PASS, with existing v2 tests unchanged.

- [ ] **Step 5: Generate and pin `privilege/protocol-v4.json`** from the Step 3 encoder. Model it on `protocol-v2.json`. Required keys:
  - `version: 4`, `purposes {challenge_v4: 8, approval_v4: 9}`, and `namespaces`.
  - `fields`: the v2 list with `selected_key` replaced by `allowed_key_count:u32be 1..8`, `allowed_keys:count u32be-length-prefixed 1..512-byte non-NUL strings, strictly ascending bytewise`, and `hint_key:u32be-length-prefixed, equal to one listed key`.
  - `golden_vector_hex`: `encode_challenge_v2(_challenge_v4()).hex()`.
  - `approval_record`: magic `50415004`, `used_key` in the key slot, and `golden_vector_hex` for `approval_record_for_onward_challenge(_challenge_v4(), _KEY_0406)`.
  - `key_set_fingerprint`: the preimage rule above and `vector` for `(_KEY_0406, _KEY_0407)`.
  - `key_labels`: `valid_hex` and `invalid_hex`, the Step 1 label cases as hex.
  - `negative_vectors` against the golden challenge, with offsets computed from the encoder: `unsorted`, `duplicate`, `empty_list` (count 0), `nine_keys`, `hint_not_listed`, `empty_key`, `oversized_key` (513), `nul_in_key`, `trailing`, `truncation`, `v2_purpose_byte` (purpose 6 under version 4).
  - `cross_version`: v2 codecs reject v4 frames and `PAP\u0004`; v4 rejects v2.

  Then add the JSON-pinned tests. Task 2's native test is the independent parity check on the same vectors.

```python
def test_v4_challenge_matches_the_cross_language_vector() -> None:
    assert (
        encode_challenge_v2(_challenge_v4()).hex() == _schema_v4()["golden_vector_hex"]
    )


def test_v4_approval_record_matches_the_cross_language_vector() -> None:
    record = approval_record_for_onward_challenge(_challenge_v4(), _KEY_0406)
    assert (
        encode_approval_record_v2(record).hex()
        == _schema_v4()["approval_record"]["golden_vector_hex"]
    )


def test_key_set_fingerprint_matches_vector() -> None:
    assert (
        key_set_fingerprint((_KEY_0406, _KEY_0407)).decode()
        == _schema_v4()["key_set_fingerprint"]["vector"]
    )


def test_key_label_vectors() -> None:
    labels = _schema_v4()["key_labels"]
    assert all(valid_key_label(bytes.fromhex(v)) for v in labels["valid_hex"])
    assert not any(valid_key_label(bytes.fromhex(v)) for v in labels["invalid_hex"])


@pytest.mark.parametrize(
    "vector", _schema_v4()["negative_vectors"], ids=lambda v: v["name"]
)
def test_v4_decoder_refuses_each_negative_vector(vector) -> None:
    with pytest.raises(ProtocolV2Error):
        decode_challenge_v2(_apply(vector))


def test_v4_decoder_survives_random_mutation() -> None:
    rng = random.Random(4)
    golden = bytes.fromhex(_schema_v4()["golden_vector_hex"])
    for _ in range(2000):
        mutated = _mutate(rng, golden)
        try:
            decoded = decode_challenge_v2(mutated)
        except ProtocolV2Error:
            continue
        assert encode_challenge_v2(decoded) == mutated  # anything accepted is canonical
```

- [ ] **Step 6: Run** `uv run --python /usr/bin/python3 pytest -q tests/test_privilege_protocol_v2.py`. Expected: PASS.

- [ ] **Step 7: Run** `make gate` and `make test`, then commit `privilege: add onward protocol v4 contract and Python codec`.

### Task 2: Native v4 codec and digest-only callers

Root native. v2 behavior is unchanged.

**Files:**
- Modify: `privilege/native/types.hpp:81-89, 147-159, 223-252`, `protocol.hpp`, `protocol.cpp:21-50, 164-178, 263-266, 755-995`
- Modify, enum switches with no `default`: `protocol.cpp:164-175` (`v1_purpose_is_valid`) and `broker.cpp:1240-1252` (`signing_purpose_text`). clang-tidy runs with `-warnings-as-errors='*'` (`gate.sh:415`), so both must name the new values in this task.
- Modify, digest only: `broker_server.cpp:3344, 3893`, `inbox_freshness_wire.cpp:88`, `seat_popup_request_verifier.cpp:650, 822`, `target_exchange_wire.cpp:582`
- Test: `tests/native/privilege/protocol_test.cpp`

**Interfaces:**
- Consumes: `privilege/protocol-v4.json` (Task 1).
- Produces (C++):
  - `SignedPurpose::challenge_v4 = 7`, `SignedPurpose::approval_v4 = 8`. Wire bytes are enum + 1, so 8 and 9.
  - `Limits::maximum_allowed_keys{8U}`, `Limits::maximum_allowed_key_bytes{512U}`.
  - `ChallengeV2` gains `std::vector<HardwareKeyFingerprint> allowed_keys;` and `HardwareKeyFingerprint hint_key;`, declared directly after `selected_key` (`types.hpp:237`) and in that order, so designated initializers read `.selected_key, .allowed_keys, .hint_key, .administrator_policy`. Same invariants as Task 1.
  - `encode_challenge_v2` and `decode_challenge_v2` handle both versions; `encode_approval_record_v2` and `decode_approval_record_v2` handle `PAP\x02` and `PAP\x04`.
  - `[[nodiscard]] auto is_challenge_v4(const ChallengeV2 &) noexcept -> bool;`
  - `[[nodiscard]] auto valid_allowed_keys(std::span<const HardwareKeyFingerprint>) noexcept -> bool;`
  - `[[nodiscard]] auto onward_challenge_digest(const ChallengeV2 &) -> Result<ChallengeDigest>;`
  - `[[nodiscard]] auto approval_record_for_onward_challenge(const ChallengeV2 &, const HardwareKeyFingerprint &key) -> Result<ApprovalRecordV2>;`
  - `[[nodiscard]] auto key_set_fingerprint(std::span<const HardwareKeyFingerprint>) -> Result<HardwareKeyFingerprint>;`
  - `[[nodiscard]] auto valid_key_label(ByteView) noexcept -> bool;`, the Task 1 label rule.
  - `approval_record_v2_for_challenge` returns `Error::invalid_input` for a v4 challenge.
  - `v1_purpose_is_valid` returns false for both new values. `signing_purpose_text` returns `nullptr` for both, so nothing can sign v4 yet; Task 3 owns the real mapping.

- [ ] **Step 1: Write the failing tests** in `protocol_test.cpp`. Add `v4_vectors_from_schema()`, which reads `privilege/protocol-v4.json` through the `__FILE__` path, like `approval_vector_from_schema()` (:112-136). Then add these checks, called from `main` next to `v2_records_are_canonical()` (:523):
  - `v4_records_match_python_vectors()`: the challenge, approval and key-set hex equal the JSON values.
  - `v4_negative_vectors_refuse()`: every `negative_vectors` entry fails `decode_challenge_v2`, including `nul_in_key`.
  - `key_label_vectors_match()`: every `key_labels.valid_hex` passes `valid_key_label` and every `invalid_hex` fails.
  - `cross_version_refuses()`: `PAP\x04` with version 2 fails, `approval_record_v2_for_challenge(v4)` fails, and `onward_challenge_digest(v2)` equals the old `approval_record_v2_for_challenge(v2)->challenge_digest`.

- [ ] **Step 2: Run** `cd privilege/native && cmake --preset gate && cmake --build --preset gate --target privilege_protocol_test`. Expected: compile failure on the new names.

- [ ] **Step 3: Implement** the Interfaces. Base64 for `key_set_fingerprint` is a local unpadded encoder in `protocol.cpp`; do not link the launcher library. Replace each digest-only `approval_record_v2_for_challenge(...)->challenge_digest` call listed under Files with `onward_challenge_digest(...)`.

- [ ] **Step 4: Build and run** the tests for every file this task touched: `cmake --build --preset gate --target privilege_protocol_test privilege_target_exchange_wire_test privilege_inbox_freshness_wire_test privilege_seat_popup_request_verifier_test privilege_broker_server_test privilege_broker_test && ctest --preset gate -R '^privilege_(protocol|target_exchange_wire|inbox_freshness_wire|seat_popup_request_verifier|broker_server|broker)_test$'`. Expected: PASS.

- [ ] **Step 5: Run** `privilege/native/gate.sh all`, `make gate` and `make test`, then commit `privilege: decode onward v4 records natively`.

### Task 3: Reviewed helper accepts v4 purposes

Root crypto helpers. The spec's change surface omits this file, but the helper refuses any approval purpose other than 4 and 7 (`approval-helper.c:464-465, 526`).

**Files:**
- Modify: `privilege/crypto/approval-helper.c:332-348, 392-412, 415-450, 464-465, 526, 540`
- Modify: `privilege/native/offline_verifier.cpp:194-198`, `seat_hardware_signer.cpp:317`, `seat_popup_request_verifier.cpp:354, 473`, `seat_challenge_verifier.cpp:444-508`, `seat_inbox_controller_main.cpp:149-150`. Each one picks the purpose name and byte from the record version.
- Modify: `privilege/native/broker.cpp:1240-1252` (`signing_purpose_text`). This task alone owns the purpose-name mapping: `challenge_v4` maps to `"challenge-v4"`, and `approval_v4` stays `nullptr` like `approval_v2`, because brokers never sign approvals. Task 6 consumes it and does not edit it.
- Modify: `privilege/lab/reviewed-artifacts.lock.json` (the 10 `review24-*` hashes)
- Test: `tests/test_privilege_crypto.py`, `tests/native/privilege/protocol_test.cpp`

**Interfaces:**
- Produces:
  - Helper purpose names `challenge-v4` (8) and `approval-v4` (9).
  - `privilege-sign --purpose approval-v4` signs only a canonical `PAP\x04` record.
  - `privilege-verify --role approval --purpose approval-v4` requires `sk_application == "ssh:ntw"` and both UP and UV flags, as for 7.
  - `--role broker --purpose challenge-v4` parses the v4 challenge.
- C++, in `protocol.hpp`:
  - `[[nodiscard]] auto onward_challenge_helper_purpose(const ChallengeV2 &) noexcept -> const char *;` returns `"challenge-v2"` or `"challenge-v4"`.
  - `[[nodiscard]] auto onward_approval_helper_purpose(const ApprovalRecordV2 &) noexcept -> const char *;` returns `"approval-v2"` or `"approval-v4"`.
  - `[[nodiscard]] auto onward_challenge_signed_purpose(const ChallengeV2 &) noexcept -> SignedPurpose;` returns `challenge_v2` or `challenge_v4`. Task 6 uses it where the target signs and re-verifies its own challenge.

- [ ] **Step 1: Write the failing tests**, modeled on `test_v2_broker_challenge_with_raw_boot_identity_uses_exact_schema_and_namespace` (:1127) and `test_v2_approval_signer_and_verifier_require_pap2_up_uv` (:1213):
  - `test_v4_broker_challenge_signs_and_verifies_under_challenge_v4`, using the Task 1 golden frame.
  - `test_v4_approval_signer_and_verifier_require_pap4_up_uv`: also asserts that `approval-v2` refuses a `PAP\x04` record, `approval-v4` refuses `PAP\x02`, and a signature made without UV fails verification.
  - `test_v4_challenge_parser_refuses_negative_vectors`: every JSON negative vector fails `--role broker --purpose challenge-v4`.

  All three use `_require_crypto_proof()`.
  - Native `onward_purpose_names_follow_version()` in `protocol_test.cpp`: for the v2 fixture the three helpers return `"challenge-v2"`, `"approval-v2"` and `SignedPurpose::challenge_v2`; for the v4 fixture `"challenge-v4"`, `"approval-v4"` and `SignedPurpose::challenge_v4`.

- [ ] **Step 2: Build the proof helper** from an OpenSSH 10.6p1 tree whose hash matches `privilege/crypto/upstream.lock`; `build.sh` checks it. One existing copy is `/mnt/work/worktrees/omarchy-auth-prompts/architecture-review-20261107/.seat-agent-build/upstream/openssh-10.6p1`. Run `privilege/crypto/build.sh --mode proof --source <tree> --output .privilege-build/crypto/review24-proof`. Then run `OMARCHY_PRIVILEGE_CRYPTO_PROOF=$PWD/.privilege-build/crypto/review24-proof uv run --python /usr/bin/python3 pytest -q tests/test_privilege_crypto.py -k v4`. Expected: FAIL.

- [ ] **Step 3: Implement** the C changes. `parse_challenge` with `expected == 8` changes one spot. Line 437 is a loop that reads two length-prefixed fields after `execution_uid` (the last `take_u32` on :436): first `selected_key`, then `administrator_policy`. For purpose 8, read the list and `hint_key` in place of that first field, then read `administrator_policy` with `field_ok` as before. It applies the Task 1 list rules and the hint-membership rule, and otherwise follows the `expected == 6` branches. `parse_approval` with purpose 9 uses `"PAP\004"`, version 4 and the purpose-7 nonzero checks. Native callers pick the name with the two helpers in Interfaces.

- [ ] **Step 4: Run** the Step 2 pytest command. Expected: PASS. (`privilege/crypto/crypto_suite.sh` runs only inside the QEMU lab guest, `privilege/lab/guest-run.sh:1899`; it is not part of this task.)

- [ ] **Step 5: Rebuild both reviewed helpers.** Run `privilege/crypto/build-reviewed.sh <tree>`. It fails at the lock check. Update the 10 `review24-*` hashes in `privilege/lab/reviewed-artifacts.lock.json` from the new `artifacts.sha256` files, then re-run until it exits 0.

- [ ] **Step 6: Run** `privilege/native/gate.sh all`, `make gate` and `make test`, then commit `privilege: accept onward v4 purposes in the reviewed helper`. The commit message names this as a reviewed-surface change that needs its own review before rollout.

### Task 4: Root policy `seat_key_choice`

Root native.

**Files:**
- Modify: `privilege/native/broker.hpp:97-106` (`RouteEnrollment`), `broker.cpp:383-387` (`JsonValue`), the `JsonParser` literal handling, `broker.cpp:1643-1700` (route parser), `broker.cpp:1457` (`root_policies_equal`), `current_policy_witness.cpp:148-165` (`same_route`)
- Test: `tests/native/privilege/broker_test.cpp`, and `tests/native/privilege/broker_server_test.cpp` for the witness (it already includes `current_policy_witness`)

**Interfaces:**
- Produces:
  - `RouteEnrollment::seat_key_choice` (`bool`, default `false`).
  - `JsonValue::value` gains `bool`, with `[[nodiscard]] auto as_bool(const JsonValue &) -> const bool *`.
  - The route field list gains `"seat_key_choice"`. The field is optional, must be a JSON boolean, and is absent by default.
  - `root_policies_equal` and the witness's `same_route` (`current_policy_witness.cpp:148`) both compare it. `same_route` is file-local and reached only through `same_root_policy` (:169), so expose `namespace detail { [[nodiscard]] auto same_root_policy_for_testing(const RootPolicy &, const RootPolicy &) -> bool; }` in `current_policy_witness.hpp`.

- [ ] **Step 1: Write the failing tests**, using the fixture style of `broker_test.cpp`:
  - `policy_accepts_seat_key_choice_true_and_false`.
  - `policy_rejects_non_boolean_seat_key_choice`: `"true"`, `1` and `null` all give `invalid_input`.
  - `policy_still_rejects_unknown_route_fields`: `"seat_key_choice_v2": true` is refused. This pins the strict-parser behavior that makes the rollout order matter.
  - `policies_differing_only_in_seat_key_choice_are_not_equal`.
  - `witness_policies_differ_on_seat_key_choice` (in `broker_server_test.cpp`): `detail::same_root_policy_for_testing` returns false for two policies equal except for the flag, and true for two identical ones.
  - `boolean_literals_are_refused_where_a_string_is_required`: for example `"selected_key": true`.
- [ ] **Step 2: Run** `cmake --build --preset gate --target privilege_broker_test privilege_broker_server_test && ctest --preset gate -R '^privilege_broker(_server)?_test$'`. Expected: FAIL.
- [ ] **Step 3: Implement.** Add `true` and `false` literals to the parser. Every existing `as_string`, `as_number`, `as_array` and `as_object` returns null for a bool, so old fields refuse it unchanged.
- [ ] **Step 4: Run** the Step 2 command. Expected: PASS.
- [ ] **Step 5: Run** `privilege/native/gate.sh all`, `make gate` and `make test`, then commit `privilege: parse the seat_key_choice route flag`.

### Task 5: Lease key scope for `OMARCHY_PRIVILEGE_SSH_KEY`

Root native and user Python. Narrowing must reach the target, which writes the list.

**Files:**
- Modify: `privilege/native/broker.hpp:178-182` (`OpenRequest`), `broker.hpp:225-234` (`RouteLease`), `broker_wire.cpp:400-467` (open encode and decode), `broker.cpp:2617-2640` (`Broker::open`)
- Modify: `lib/privilege_route_client.py:159-169`, `lib/privilege_client.py:428-433`, `lib/privilege_cli.py:231, 260`, `lib/privilege_cli_runtime.py:279-293`, `lib/privilege_remote_broker.py:286`, `lib/privilege_ssh_client.py:769-800`
- Test: `tests/native/privilege/broker_wire_test.cpp`, `tests/native/privilege/broker_test.cpp`, `tests/test_privilege_route_client.py`, `tests/test_privilege_cli.py`, `tests/test_privilege_cli_runtime.py`, `tests/test_privilege_ssh_client.py`

**Interfaces:**
- Produces (C++): `enum class LeaseKeyScope : std::uint8_t { route_set = 0, selected_only = 1 };`. `OpenRequest::key_scope` and `RouteLease::key_scope` both default to `route_set`.
- Produces (wire): the open payload may end with one trailing byte. Absent means `route_set`, `0x01` means `selected_only`, and any other value or more bytes is `invalid_input`.
- Produces (Python):
  - `OpenRoute.only_selected_key: bool = False`.
  - `encode_open` appends `b"\x01"` only when it is true.
  - CLI `privilege-seat open ... --only-key` sets `ParsedRequest.only_selected_key: bool = False` (`lib/privilege_cli.py`, parsed beside `--key` at :231).
  - `privilege_client.py:429` builds the local `OpenRoute` with `only_selected_key=request.only_selected_key`.
  - The counterpart open in `PrivilegeCLIRuntime._open` (`privilege_cli_runtime.py:254`) builds `OpenRoute(lease.route_id, lease.remaining_lifetime_ns, lease.selected_key, only_selected_key=request.only_selected_key)` at :280. The scope comes from the caller's `ParsedRequest`, which `_open` already receives; the broker's lease reply carries no scope and is not changed.
  - `resolve_session` passes `--only-key` exactly when `OMARCHY_PRIVILEGE_SSH_KEY` is set. An override not in `KEY_LABELS` (`privilege_ssh_client.py:808`) raises before any open.

- [ ] **Step 1: Write the failing tests:**
  - Native `open_frame_without_scope_byte_is_route_set`. This is Review Focus 5.
  - Native `open_frame_with_scope_0x01_is_selected_only`.
  - Native `open_frame_with_scope_0x02_or_two_bytes_refuses`.
  - Native `lease_records_key_scope`.
  - Python `test_encode_open_appends_scope_byte_only_when_narrowed`, comparing the frame against the native fixture bytes.
  - Python `test_override_unknown_label_refuses` (`OMARCHY_PRIVILEGE_SSH_KEY=0499`).
  - Python `test_override_opens_with_only_key`: the open argv contains `--key 0407 --only-key`.
  - Python `test_no_override_keeps_plugged_key_guess_without_only_key`.
  - Python `test_open_passes_only_key_to_both_local_and_counterpart_open` in `tests/test_privilege_cli_runtime.py`: with a fake `RouteClient`, `--only-key` makes both recorded `OpenRoute` values carry `only_selected_key=True`, and without it both carry `False`.
- [ ] **Step 2: Run** `cmake --build --preset gate --target privilege_broker_test privilege_broker_wire_test && ctest --preset gate -R '^privilege_broker(_wire)?_test$'`, and `uv run --python /usr/bin/python3 pytest -q tests/test_privilege_route_client.py tests/test_privilege_cli.py tests/test_privilege_cli_runtime.py tests/test_privilege_ssh_client.py`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces. `Broker::open` stores `key_scope` with the lease. It still checks the key with `route_enrollment_allows` (:2624).
- [ ] **Step 4: Run** the Step 2 commands. Expected: PASS.
- [ ] **Step 5: Run** `privilege/native/gate.sh all`, `make gate` and `make test`, then commit `privilege: let an explicit key override narrow the route lease`.

A new client that sends `--only-key` to a target broker older than this release has its open refused. The rollout installs every target before any user release (final task).

### Task 6: Target issues v4 when the route is flagged

Root native.

**Files:**
- Modify: `privilege/native/launcher.hpp:241-245`, `launcher.cpp:1662-1772` (`prepare_onward_job`), `broker.cpp:2411-2423` (`onward_lease_key_locked`, which also returns the scope), `broker.cpp:2462-2530` (`prepare_and_sign_onward_internal`)
- Modify, target signing path: `broker.cpp:1175-1235` (`challenge_v2_matches_claim`, which today requires `protocol_version == 2`, purpose `challenge_v2` and `selected_key` in `allowed_keys` at :1192-1210), and `broker.cpp:1774-1805` (`sign_target_challenge_v2`, which signs at :1795 and re-verifies at :1800 under a hard-coded `SignedPurpose::challenge_v2`). Without these, every v4 challenge is refused before signing.
- Modify: `broker.hpp`, declaring `onward_list_matches_route`
- Test: `tests/native/privilege/launcher_test.cpp`, `tests/native/privilege/broker_test.cpp`

**Interfaces:**
- Consumes: `RouteEnrollment::seat_key_choice` (Task 4), `RouteLease::key_scope` (Task 5), `valid_allowed_keys` and `is_challenge_v4` (Task 2), and `onward_challenge_signed_purpose` plus the `signing_purpose_text` mapping (Task 3; this task does not edit the mapping).
- Produces:
  - `struct OnwardKeyChoice final { HardwareKeyFingerprint hint; std::vector<HardwareKeyFingerprint> allowed; };` in `launcher.hpp`. An empty `allowed` means v2.
  - `[[nodiscard]] auto onward_key_choice(const RouteEnrollment &, const HardwareKeyFingerprint &lease_key, LeaseKeyScope) -> Result<OnwardKeyChoice>;`
  - `Launcher::prepare_onward_job(..., const OnwardKeyChoice &keys)` replaces the `selected_key` parameter.
  - `[[nodiscard]] auto onward_list_matches_route(const RouteEnrollment &, const ChallengeV2 &) -> bool;` in `broker.hpp`: true iff `allowed_keys` equals `sorted(route.allowed_keys)`, or is exactly one member of it, and `hint_key` is listed. Task 8 (seat) and this task (target) both use it.
  - `challenge_v2_matches_claim` accepts either v2 as today, or `protocol_version == 4`, purpose `challenge_v4`, `enrollment->seat_key_choice`, empty `selected_key` and `onward_list_matches_route`. Every other check is unchanged.
  - `sign_target_challenge_v2` signs and re-verifies under `onward_challenge_signed_purpose(request.challenge)`.

`onward_key_choice` rules:
- Flag off: `{lease_key, {}}`.
- Flag on with `selected_only`: `{lease_key, {lease_key}}`.
- Flag on with `route_set`: `{lease_key, sorted(enrollment.allowed_keys)}`.
- The lease key must be a member of the route's set.
- More than 8 keys, or a list `valid_allowed_keys` rejects, gives `Error::denied`. It never truncates.
- The list is never read from anything but root policy and the lease.

- [ ] **Step 1: Write the failing tests:**
  - `flag_off_prepares_v2_exactly_as_before`: the challenge bytes equal the pre-change fixture.
  - `flag_on_prepares_v4_with_sorted_route_set`: the policy lists 0407 before 0406, and the challenge lists them in sorted order. This is Review Focus 1.
  - `flag_on_selected_only_prepares_single_key_list`.
  - `hint_is_the_lease_key`.
  - `nine_allowed_keys_refuse_to_prepare`. This is Review Focus 4.
  - `v4_job_challenge_key_is_empty_so_v2_guards_refuse`: `job_key_is_usable(v4_challenge.selected_key) == false`. This is the only test of that assertion (Review Focus 2).
  - `broker_signs_v4_challenge_under_challenge_v4`, using the test signer seam that `broker_test` already uses for v2. Assert the signer saw purpose `challenge_v4` and the verify step used the same purpose.
  - `claim_match_accepts_v4_on_flagged_route`.
  - `claim_match_refuses_v4_on_unflagged_route`.
  - `claim_match_refuses_v4_with_key_outside_route_set` and `claim_match_refuses_v4_with_two_of_three_keys`.
  - `claim_match_still_accepts_v2_unchanged`.
  - `onward_list_matches_route_cases`: the full sorted set, a single member, reversed policy order, a non-member, a hint not listed.
- [ ] **Step 2: Run** `cmake --build --preset gate --target privilege_launcher_test privilege_broker_test && ctest --preset gate -R '^privilege_(launcher|broker)_test$'`. Expected: FAIL.
- [ ] **Step 3: Implement.** `prepare_onward_job` builds `ChallengeV2{.protocol_version = 4U, .purpose = SignedPurpose::challenge_v4, ..., .selected_key = {}, .allowed_keys = keys.allowed, .hint_key = keys.hint, ...}` when `keys.allowed` is non-empty, and keeps the v2 literal (:1746-1764) otherwise. Then make the two target-signing changes in Interfaces.
- [ ] **Step 4: Run** the Step 2 command. Expected: PASS.
- [ ] **Step 5: Run** `privilege/native/gate.sh all`, `make gate` and `make test`, then commit `privilege: issue onward v4 challenges on flagged routes`.

### Task 7: Target and launcher accept a v4 receipt by membership

Root native.

**Files:**
- Modify: `privilege/native/offline_verifier.cpp:354-425`, `target_exchange_wire.cpp:282-302, 731, 830-860`, `broker_server.hpp`, `broker_server.cpp:3092-3170` (`approve_target`), `launcher.cpp:1041-1050` (`held_approval_frame`), `launcher.cpp:1464-1474` (`job_challenge_key`, `receipt_key_matches_job`), `launcher.hpp:193-201`
- Test: `tests/native/privilege/launcher_test.cpp`, `tests/native/privilege/target_exchange_wire_test.cpp`, `tests/native/privilege/broker_server_test.cpp`

**Interfaces:**
- Consumes: `approval_record_for_onward_challenge` (Task 2), and helper purpose `approval-v4` (Task 3).
- Produces:
  - `receipt_key_matches_job(receipt_key, challenge, challenge_v2)`. For a v4 challenge it returns true iff the key is in `challenge_v2->allowed_keys`. v1 and v2 are unchanged.
  - `held_approval_frame(const JobRecord &, const HardwareKeyFingerprint &receipt_key) -> Result<Bytes>`. For v4 it derives the expected record with the receipt's key.
  - `canonical_approval` (`target_exchange_wire.cpp:293`) accepts `protocol_version` 2 with `approval_v2`, or 4 with `approval_v4`.
  - `decode_approve_request` decodes both record magics.
  - `OfflineApprovalVerifier::verify(const ChallengeV2 &, ...)`, v4 branch. It requires all of: `approval.selected_key` (the used key) is in `target_challenge.allowed_keys`; it equals `route.selected_key` (set by `approve_target`); the enrolled public key matches it; the expected record is `approval_record_for_onward_challenge(challenge, used)`; and the helper purpose is `approval-v4`.
  - `[[nodiscard]] auto approval_key_allowed(const RouteEnrollment &current, const ChallengeV2 &retained, const HardwareKeyFingerprint &used) -> bool;` in `broker_server.hpp`. For v2 it is today's check (:3127-3130). For v4 it requires `used` in `retained.allowed_keys` and in `current.allowed_keys`.
  - `approve_target` calls `approval_key_allowed` in place of the inline check, then sets `job_route.selected_key = approval.selected_key` (today :3136).

- [ ] **Step 1: Write the failing tests:**
  - `v4_receipt_with_either_listed_key_commits`.
  - `v4_receipt_key_outside_list_refuses`.
  - `approval_key_allowed_refuses_key_missing_from_current_policy`: a direct test of the new pure check. The retained challenge lists 0406 and 0407, the current enrollment lists only 0407, and `approval_key_allowed(enrollment, challenge, key_0406)` is false while `key_0407` is true. This exercises the at-approval-time `allowed_keys` rule on its own; end to end it is shadowed by the policy-equality check below.
  - `v4_approval_after_policy_file_change_refuses_at_authority`: rewrite the policy file with 0406 removed, then approve with 0406. Assert the refusal stage is `authority_before_verify` and no commit happens.
  - Downgrade and replay:
    - `v4_receipt_against_v2_challenge_refuses`.
    - `v2_receipt_against_v4_challenge_refuses`.
    - `v4_record_replayed_under_other_route_or_nonce_refuses`.
  - `approve_request_without_up_uv_flags_refuses`: the flags byte other than `0x03` is refused at `target_exchange_wire.cpp:840`.
  - `receipt_key_equals_record_used_key`: after commit, the receipt's `key_` equals the `used_key` decoded from the committed `PAP\x04` record. Per the recorded deviation, the key lives in the hardware-signed `PAP\x04` record; the target's signed result (`StatusOutcome`, `status_protocol.hpp:32-38`) carries no key and is not changed, so the tests check the record.
  - `flag_lowered_with_pending_v4_job_refuses_then_v2_after_reload`: with a v4 job pending, change the root policy file to flag off. `approve_target` then refuses, because `has_current_policy_and_authority` (`broker_server.cpp:1562-1583`) sees a different policy, and the job settles `NotStarted`. A broker built from the new policy prepares v2.
- [ ] **Step 2: Run** `cmake --build --preset gate --target privilege_launcher_test privilege_target_exchange_wire_test privilege_broker_server_test && ctest --preset gate -R '^privilege_(launcher|target_exchange_wire|broker_server)_test$'`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces. Keep the v2 code paths byte-for-byte.
- [ ] **Step 4: Run** the Step 2 command. Expected: PASS.
- [ ] **Step 5: Run** `privilege/native/gate.sh all`, `make gate` and `make test`, then commit `privilege: accept a v4 receipt from any listed key`.

### Task 8: Seat verifies v4 challenges and builds label-less cards

Root native.

**Files:**
- Modify: `privilege/native/seat_popup_request_verifier.cpp:149-154, 519-541, 800-866`, `popup_admission.{hpp,cpp}:59-76, 387-398, 475-481, 617-700`, `seat_popup_service.{hpp,cpp}:162-172, 212-227, 303, 460`, `seat_context_socket.cpp:42-47, 308-324, 647-710`, `seat_inbox_controller_runtime.cpp:92-100, 262-273`
- Modify: `privilege/protocol-v4.json`, adding `card_record_v2` and `verifier_context_v2` vectors, each with `negative_vectors` (format as in Task 1): `label_bad_charset` (`04.06`), `label_17_bytes`, `label_empty`, `nine_labels`, `duplicate_label`, `nonempty_selected_label_with_list`, `trailing`, `truncation`
- Test: `tests/native/privilege/seat_popup_request_verifier_test.cpp`, `popup_admission_test.cpp`, `seat_popup_service_test.cpp`, `seat_context_socket_test.cpp`, `seat_inbox_controller_runtime_test.cpp`

**Interfaces:**
- Consumes: `is_challenge_v4`, `key_set_fingerprint`, `valid_key_label` (Task 2); `onward_list_matches_route` (Task 6); `RootPolicy::label_for_displayed_key` (`broker.hpp:149`).
- Produces:
  - Card and context labels must pass `valid_key_label`; a label that fails refuses the admission rather than being shown.
  - `PopupAdmissionCard` gains `std::vector<Bytes> allowed_key_labels;`. A v4 card has an empty `selected_key_label`, 1 to 8 labels in list order, and `key_fingerprint == key_set_fingerprint(list)`. Its magic is `PUC\x02`; `PUC\x01` is unchanged.
  - `PopupAdmission.selected_key` for v4 holds the key-set fingerprint. It fits the 50-byte `popup_fingerprint_ok` slot in the signed `PUA` record (`approval-helper.c:250-258, 286`), so the helper does not change.
  - `PopupVerifierContext` gains `std::vector<Bytes> allowed_key_labels`. The context response is `PVCR\x02` when the list is non-empty, with an empty label blob followed by `u8 count` and the labels.
- In the v4 branch of `seat_inbox_controller_runtime.cpp`:
  - Line 98 requires `challenge.hint_key == selector.selected_key`. The selector is the lease key, which the hint copies.
  - Line 271 requires the record key to be in `allowed_keys`.

- [ ] **Step 1: Write the failing tests:**
  - `v4_challenge_with_policy_set_admits_and_card_lists_labels_in_order`.
  - `v4_challenge_with_reversed_policy_order_still_admits`. This is Review Focus 1.
  - `v4_list_with_key_not_in_seat_policy_refuses`.
  - `v4_list_subset_of_two_refuses`: with 3 policy keys, a 2-key list is neither the set nor a single member.
  - `v4_hint_not_listed_refuses`.
  - `v4_listed_key_without_label_refuses`.
  - `puc2_round_trip_and_vector`, matching `card_record_v2` in JSON.
  - `puc1_bytes_unchanged`.
  - `pvcr2_round_trip_empty_label_and_list`.
  - `pvcr1_unchanged`.
  - `puc2_negative_vectors_refuse` and `pvcr2_negative_vectors_refuse`: every JSON negative vector for each record fails to decode.
  - `v4_policy_label_with_bad_charset_refuses_admission`: a root-policy label `04.06` for a listed key refuses before the card opens.
  - `inbox_runtime_v4_hint_must_equal_selector`.
- [ ] **Step 2: Run** `cmake --build --preset gate --target privilege_seat_popup_request_verifier_test privilege_popup_admission_test privilege_seat_popup_service_test privilege_seat_context_socket_test privilege_seat_inbox_controller_runtime_test && ctest --preset gate -R '^privilege_(seat_popup_request_verifier|popup_admission|seat_popup_service|seat_context_socket|seat_inbox_controller_runtime)_test$'`. Expected: FAIL.
- [ ] **Step 3: Implement.** `challenge_matches` (:519-541) accepts `protocol_version` 2 with `challenge_v2` and the existing `route_allows`, or 4 with `challenge_v4` and `onward_list_matches_route`. The label for each listed key comes from `label_for_displayed_key`. In v4, `valid_verified_request` (`seat_popup_service.cpp:212-227`) and the consume check (`popup_admission.cpp:475-481`) compare the card fingerprint with `key_set_fingerprint` of the verified list instead of resolving one label.
- [ ] **Step 4: Run** the Step 2 command. Expected: PASS.
- [ ] **Step 5: Run** `privilege/native/gate.sh all`, `make gate` and `make test`, then commit `privilege: admit v4 challenges at the seat with a label-less card`.

### Task 9: Seat signer tries the allowed handles

Root native. This task creates the plan's only new native unit: three files, `seat_fido_census.hpp`, `seat_fido_census.cpp` and its test.

**Files:**
- Create: `privilege/native/seat_fido_census.hpp`, `privilege/native/seat_fido_census.cpp`, `tests/native/privilege/seat_fido_census_test.cpp`. Add a library target and the `privilege_seat_fido_census_test` executable and `add_test` to `CMakeLists.txt`, and all three files to both file lists in `gate.sh` (`run_format` :308, `run_lint` :410).
- Modify: `privilege/native/root_seat_admission_controller.hpp:23-28`, `root_seat_admission_controller.cpp:353-417`, `seat_hardware_signer.hpp`, `seat_hardware_signer.cpp:36-50, 189-280, 396-443`
- Test: `tests/native/privilege/seat_fido_census_test.cpp` (created above), `seat_hardware_signer_test.cpp`, `root_seat_admission_controller_test.cpp`

**Interfaces:**
- Consumes: `approval_record_for_onward_challenge`, `valid_key_label` (Task 2); `onward_approval_helper_purpose` (Task 3), which `run_helper` now uses instead of the fixed `"approval-v2"` at :317.
- Produces (census, sysfs only, never opens `/dev/hidraw*`):
  - `struct FidoDeviceIdentity final { std::string usb_path; std::uint32_t busnum{}; std::uint32_t devnum{}; std::uint16_t vendor{}; std::uint16_t product{}; std::string serial; };`
  - `struct FidoCensus final { std::string boot_id; std::vector<FidoDeviceIdentity> devices; };`
  - `[[nodiscard]] auto take_fido_census(const std::filesystem::path &hidraw_class, const std::filesystem::path &boot_id) -> Result<FidoCensus>;` Production paths are `/sys/class/hidraw` and `/proc/sys/kernel/random/boot_id`.
  - `[[nodiscard]] auto same_fido_census(const FidoCensus &, const FidoCensus &) noexcept -> bool;`
  - A node counts as FIDO when its `device/report_descriptor` starts with usage page bytes `06 d0 f1`. The USB ancestor is found the way `lib/keys.py:123-138` finds it: walk up to the directory with `busnum` and `devnum`, then read `idVendor`, `idProduct` and an optional `serial`.
- Produces (signer):
  - `struct SeatHelperDiagnostic final { std::uint8_t stage{}; std::int32_t error{}; };`
  - `struct SeatHelperOutcome final { Result<Bytes> signature; std::optional<SeatHelperDiagnostic> diagnostic; };`
  - `struct SignedSeatKeyApproval final { ApprovalRecordV2 record; Bytes signature; };`
  - `SeatHardwareApprovalSigner` gains `virtual auto sign_listed(const ChallengeV2 &challenge, ByteView pin, const SeatHardwareApprovalGuard &guard, std::chrono::nanoseconds time_left) -> Result<SignedSeatKeyApproval>`. Its default returns `Error::unsupported_operation`, so existing test fakes compile unchanged. `RootSeatHardwareSigner` overrides it.
  - `detail::sign_trying_keys(const ChallengeV2 &, std::size_t device_count, const std::function<SeatHelperOutcome(const ApprovalRecordV2 &, std::chrono::milliseconds)> &run_one, const std::function<Result<void>()> &device_unchanged, const SeatHardwareApprovalGuard &, const std::function<std::chrono::nanoseconds()> &time_left) -> Result<SignedSeatKeyApproval>`.
  - `RootSeatAdmissionController::sign_approval`, v4 branch. It calls `signer.sign_listed(challenge, pin, guard, deadline - clock.now())`. It encodes the returned record and logs `omarchy-privilege seat-hardware stage=21 used=<label> tries=<n> exit=0`.

The loop rule, which the signatures do not fix:

```text
order   = [hint_key] + [k for k in allowed_keys if k != hint_key]
order   = order if device_count == 1 else [hint_key]          # 0 or 2+ devices: hint only, as today
for key in order:
    left = time_left();  if left < 10s: return expired          # one touch must still fit
    device_unchanged() or return denied (log stage=22)          # census differs: no PIN reaches a device
    guard.check() or return its error
    outcome = run_one(approval_record_for_onward_challenge(challenge, key), min(120s, left))
    if outcome.signature: return {record, signature}            # at most one signature exists
    if outcome.diagnostic != {stage 7, error -4}: return denied # wrong PIN is -43; absent diagnostic stops
return denied
```

`RootSeatHardwareSigner::sign_listed` does three things in order. It holds `hardware_mutex_` for the whole loop, keeping the existing `try_to_lock`. It takes the census once and passes `device_count` and a `device_unchanged` closure that re-takes and compares the census. Before any helper run, it checks `verify_root_owned_hardware_key_binding` for every listed key. A missing handle fails closed.
- The label rule for handles becomes `valid_key_label`, replacing the `0406`/`0407` literals at :419-425.
- `collect` (:244-280) returns `SeatHelperOutcome` so the diagnostic reaches the loop. The existing `sign()` keeps returning `Result<Bytes>`.
- The PIN is the one buffer claimed at `root_seat_admission_controller.cpp:385`. Every handle try in this approval reuses it. The `WipePin` scope (:392-403) encloses the whole `sign_listed` call, so the buffer is erased exactly once when signing ends, on every exit path: signature, wrong PIN, other helper failure, cancel, device change, expiry, binding failure and exception. This is a recorded deviation from the spec's "wiped after each attempt": a retry with the next handle needs the same PIN, and asking again would cost the owner a PIN entry per wrong guess. The PIN stays in root memory at most until the approval deadline.

- [ ] **Step 1: Write the failing tests.** Census, against a temp fake sysfs tree:
  - `census_counts_only_fido_usage_page`.
  - `census_reads_usb_identity_and_optional_serial`.
  - `census_differs_on_new_device_or_changed_devnum`.

  Loop, with fakes for `run_one`, `device_unchanged`, guard and clock:
  - `hint_key_is_tried_first`.
  - `stage7_minus4_tries_next_listed_key`.
  - `wrong_pin_minus43_stops_after_one_try`.
  - `other_stage_or_code_stops`.
  - `missing_diagnostic_stops`. This is Review Focus 3.
  - `cancel_between_tries_stops`.
  - `at_most_one_signature`: two fakes would succeed, and exactly one runs.
  - `helper_timeout_is_min_120s_and_time_left`.
  - `under_10s_left_returns_expired_without_running`.
  - `device_change_before_second_try_fails_closed_without_running`.
  - `two_devices_try_only_the_hint`.

  Signer and controller:
  - `mutex_released_after_failure_allows_next_sign`.
  - `controller_v4_returns_pap4_naming_the_signing_key`.
  - `controller_v2_path_unchanged`.
  - `pin_reused_across_tries_and_wiped_once`: through the existing fake `HardwareSigner` (:584), the fake sees the same PIN bytes on the first and second try, and the controller's buffer is all zero after `sign_approval` returns.
  - `pin_wiped_on_every_exit_path`: parameterized over signature, wrong PIN (-43), missing diagnostic, cancel, device change, under-10-s expiry and a missing handle binding. Each case ends with the controller's PIN buffer all zero.
- [ ] **Step 2: Run** `cmake --preset gate && cmake --build --preset gate --target privilege_seat_fido_census_test privilege_seat_hardware_signer_test privilege_root_seat_admission_controller_test && ctest --preset gate -R '^privilege_(seat_fido_census|seat_hardware_signer|root_seat_admission_controller)_test$'`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces.
- [ ] **Step 4: Run** the Step 2 command. Expected: PASS.
- [ ] **Step 5: Run** `privilege/native/gate.sh all`, `make gate` and `make test`, then commit `privilege: try each listed handle on the one plugged key`.

### Task 10: Python seat path accepts v4

Root bundles `privilege-inbox-approval` and `privilege-popup-verify`, and the user release.

**Files:**
- Modify: `lib/privilege_protocol_v2.py` (the shared helper below), `lib/privilege_challenge_v2.py:52-149`, `lib/privilege_inbox_approval_entry.py:53-76`, `lib/privilege_root_seat_controller.py:219-225`, `lib/privilege_seat_approval_session.py:193-199`, `lib/privilege_inbox_dispatch.py:165, 564-571`, `lib/privilege_inbox_helper_entry.py:217`, `lib/privilege_inbox_freshness_wire.py:216`, `lib/privilege_direct_queued_controller.py:388`, `lib/privilege_seat_admission_wire.py:74`, `lib/privilege_seat_admission_client.py`, `lib/privilege_seat_v2.py:240-285`
- Test: the matching `tests/test_privilege_*.py` files, plus `tests/test_privilege_seat_v2.py`; the bundle build test lives in `tests/test_privilege_inbox_approval_entry.py`

**Interfaces:**
- Consumes: Task 1's Python API.
- Produces:
  - `ChallengeV2Enrollment` gains `allowed_keys: tuple[bytes, ...]`.
  - `NativeChallengeV2Verifier._matches` accepts v4 under `BrokerPurpose.CHALLENGE_V4` when the list equals `tuple(sorted(enrollment.allowed_keys))`, or is one member, and the hint is listed.
  - One shared helper in `lib/privilege_protocol_v2.py`: `approval_record_matches_challenge(challenge: ChallengeV2, record: ApprovalRecordV2) -> bool`. It returns true iff `record == approval_record_for_onward_challenge(challenge, record.selected_key)`, and false when that raises `ProtocolV2Error`. For v4 that requires the key to be listed.
  - The three returned-record sites call it and nothing else: `privilege_root_seat_controller.py:219`, `privilege_seat_approval_session.py:199` and `privilege_inbox_dispatch.py:569`. None keeps its own copy of the comparison.
  - The four digest-only sites call `onward_challenge_digest`: `privilege_inbox_dispatch.py:165`, `privilege_inbox_helper_entry.py:217`, `privilege_inbox_freshness_wire.py:216` and `privilege_direct_queued_controller.py:388`.
  - `SeatControllerV2.run` (`privilege_seat_v2.py`) stays v2-only. It raises `UnknownV2EnrolledKey` for a v4 challenge with an explicit `is_challenge_v4` check before `_key_label(roster, challenge.selected_key)` at :248, instead of relying on the empty fingerprint failing the roster lookup.
  - `enrolled_inbox_route` selects the route by `challenge.hint_key` for v4.

- [ ] **Step 1: Write the failing tests:**
  - `test_v4_challenge_verifies_against_enrolled_set`.
  - `test_v4_challenge_with_foreign_key_refuses`.
  - `test_root_seat_controller_accepts_pap4_for_any_listed_key`.
  - `test_root_seat_controller_refuses_pap4_for_unlisted_key`.
  - `test_inbox_dispatch_accepts_pap4_for_listed_key`.
  - `test_inbox_approval_entry_selects_route_by_hint`.
  - `test_approval_record_matches_challenge` in `tests/test_privilege_protocol_v2.py`: true for a v2 record and for a v4 record with either listed key; false for an unlisted key, a v2 record against the v4 challenge, a v4 record against the v2 challenge, and a record with another nonce.
  - `test_seat_controller_v2_refuses_v4_challenge` in `tests/test_privilege_seat_v2.py`: `SeatControllerV2.run` with a v4 challenge raises `UnknownV2EnrolledKey` and never reaches the signer. This is Review Focus 2. Separately, `_key_label(roster, b"")` raises `UnknownV2EnrolledKey`, pinning the fallback.
  - `test_inbox_approval_bundle_builds_with_v4_imports`.
- [ ] **Step 2: Run** `uv run --python /usr/bin/python3 pytest -q` on those files. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces.
- [ ] **Step 4: Run** the Step 2 command. Expected: PASS.
- [ ] **Step 5: Run** `make gate` and `make test`, then commit `privilege: carry v4 through the Python seat path`.

### Task 11: Python card and context wires carry the label list

Root bundle `privilege-popup-verify`, and the user release.

**Files:**
- Modify: `lib/privilege_popup_card_wire.py:34-45, 156-261`, `lib/privilege_popup_context_socket.py:34-35, 142-143, 200-230, 313-357`, `lib/privilege_popup_verifier.py:79-104, 198`, `lib/privilege_popup_verifier_entry.py:255, 283`
- Test: `tests/test_privilege_popup_card_wire.py`, `test_privilege_popup_context_socket.py`, `test_privilege_popup_verifier.py`, `test_privilege_popup_verifier_entry.py`, `test_privilege_popup_verifier_bundle.py`

**Interfaces:**
- Consumes: the Task 8 `card_record_v2` and `verifier_context_v2` vectors.
- Produces:
  - `PopupAdmissionCardRecord.allowed_key_labels: tuple[bytes, ...] = ()`, with `PUC\x02` decode and encode.
  - `PVCR\x02` decode.
  - `PopupAdmissionExpectation` compares the label list for v4.
  - The verifier entry's card JSON. v2 is unchanged. v4 has `"keyLabel": ""`, `"keyLabels": ["0406", "0407"]` and `"keyFingerprint": <key-set fingerprint>`.

- [ ] **Step 1: Write the failing tests:**
  - `test_puc2_matches_native_vector`.
  - `test_puc1_unchanged`.
  - `test_pvcr2_matches_native_vector`.
  - `test_puc2_negative_vectors_refuse` and `test_pvcr2_negative_vectors_refuse`: every Task 8 JSON negative vector for each record raises.
  - `test_card_label_rule_matches_key_label_vectors`: `_valid_key_label` accepts every `key_labels.valid_hex` and refuses every `invalid_hex` from `protocol-v4.json`.
  - `test_v4_expectation_requires_same_label_list`.
  - `test_verifier_entry_emits_keylabels_only_for_v4`.
  - `test_popup_verifier_bundle_still_builds`.
- [ ] **Step 2: Run** `uv run --python /usr/bin/python3 pytest -q` on those files. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces. The popup-verify bundle (`privilege/packaging/build-popup-verifier.py:23`) does not include `privilege_protocol_v2`, so `privilege_popup_card_wire.py` carries its own `_valid_key_label` and the context socket imports it from there; do not add a module to the bundle. The 0406/0407 checks at `privilege_popup_card_wire.py:189`, `privilege_popup_context_socket.py:227` and `privilege_popup_verifier.py:101` stay for the v2 forms only.
- [ ] **Step 4: Run** the Step 2 command. Expected: PASS.
- [ ] **Step 5: Run** `make gate` and `make test`, then commit `privilege: pass the allowed key labels to the card`.

### Task 12: v4 card text

User release.

**Files:**
- Modify: `ssh-askpass/plugin/PrivilegeModel.js:15-17, 76-111, 121-197`
- Test: `ssh-askpass/plugin/test-privilege-model.js`, `tests/fixtures/auth-card/tst_auth_card.qml`

**Interfaces:**
- Consumes: the Task 11 card JSON.
- Produces:
  - `validate` accepts exactly the v2 key set, as now, or the v2 key set plus `keyLabels`. The second form requires `keyLabel === ""` and `keyLabels` holding 1 to 8 unique labels matching `/^[0-9A-Za-z_-]{1,16}$/`.
  - For v4, `presentation` returns these values:
    - `promptLabel`: "Security key PIN".
    - Touch status: "Touch your security key".
    - `phaseAction("touch")`: "Touch your security key to approve this root command".
    - `seat` row: "Approve on <seat>", with no key.
    - `summary`: no "· Key" part.
    - Details: add "Allowed keys: 0406, 0407".
    - Diagnostics: "Key set: <fingerprint>" replaces "Key fingerprint".

- [ ] **Step 1: Write the failing tests** in `test-privilege-model.js`:
  - `v4` payload: `presentation(v4("pin")).promptLabel === "Security key PIN"`.
  - `presentation(v4("touch")).status === "Touch your security key"`.
  - The details include "Allowed keys: 0406, 0407".
  - `rows(v4("pin")).seat === "Approve on Laptop"`.
  - Every existing v2 assertion still holds.
  - Negative cases: `keyLabels` on a payload whose `keyLabel` is "0406"; nine labels; a duplicate label; a 17-byte label; an empty label; labels with a bad character (`04.06`, `04 06`, `04/06`, `é`); `keyLabel: ""` with no `keyLabels`. These are the `key_labels.invalid_hex` cases from `protocol-v4.json`, written as JS strings.

  In `tst_auth_card.qml`, add `test_remote_v4_touch_uses_generic_text`, modeled on `test_remote_touch_keeps_command_and_uses_icon` (:68-75).
- [ ] **Step 2: Run** `cd ssh-askpass/plugin && node test-privilege-model.js`, and `make test-ui`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces.
- [ ] **Step 4: Run** the Step 2 commands. Expected: PASS.
- [ ] **Step 5: Run** `make gate` and `make test`, then commit `askpass: show the generic key text for v4 requests`.

The spec's "Touch your security key again to try key N" and "Approved with key N" rows are not built here. The seat has no channel to update the card mid-request: it sends only open and close (`lib/privilege_popup_adapter.py:92-95`). The card sets "touch" itself after the PIN (`ssh-askpass/privilege-plugin/shell.qml:117-129`) and closes on approval. The seat's stage 21 log line records which key signed and how many tries it took.

### Task 13: Documentation

No artifacts.

**Files:**
- Modify: `docs/architecture/remote-privilege.md` (v4, the list, `hint_key`, `used_key`, lease key scope), `docs/architecture/authentication-ui.md` (the v4 card texts, and the missing "touch again" channel as an open item), `docs/architecture/remote-privilege-deployment.md` (a `seat_key_choice` column per route, all off), `machines/omarchy-main.md`, `machines/omarchy-legion-laptop.md`, `machines/omarchy-basement.md`, `machines/omarchy-asus-l203m.md` (a "v4 support: not installed; flag: off" line each)
- Modify: `skills/security-keys/SKILL.md:55-57`. This is spec follow-up 2: the launcher and login helper do read which key is plugged in, inside a turn.

`README.md:113-131` (serial and `ykman` for adding a key) is left for Phase 3, because Phase 1 keeps the serial.

- [ ] **Step 1:** Edit the files. Cite only lines from commits on this branch, and set `last_verified: "2026-11-14"` where a file has the field.
- [ ] **Step 2: Run** `make gate` and `make test`. Expected: PASS.
- [ ] **Step 3: Commit** `docs: describe protocol v4 key choice and its rollout state`.

### Task 14: Whole-branch gates and rollout checklist (stops for the owner)

- [ ] **Step 1: Run** `make gate`. Expected: zero ruff and basedpyright findings.
- [ ] **Step 2: Run** `make test`. Expected: pytest, JS, shell and Qt suites pass, with no new skips except the existing `OMARCHY_PRIVILEGE_CRYPTO_PROOF` ones.
- [ ] **Step 3: Run** `privilege/native/gate.sh all`. Expected: format, strict build, clang-tidy and every ctest pass, including `privilege_seat_fido_census_test`.
- [ ] **Step 4: Run** `OMARCHY_PRIVILEGE_CRYPTO_PROOF=$PWD/.privilege-build/crypto/review24-proof uv run --python /usr/bin/python3 pytest -q tests/test_privilege_crypto.py`. Expected: PASS.
- [ ] **Step 5:** Request the whole-branch review. Task 3, the reviewed helper, needs its own reviewer pass. **Stop here. Everything below is the owner's.**

**Rollout checklist** (owner-run; implementers do not execute it):

1. **Build the candidate.**
   - Run `privilege/crypto/build-reviewed.sh <tree>` (lock check passes), then `make build-privilege-candidate`.
   - Compare `.privilege-build/production-candidate/manifest.json` with the installed `9122e4b` set (payload `f34a5ba0…`).
   - Expect these to change: the native binaries, the three crypto helpers, and the root bundles `privilege-inbox-approval`, `privilege-popup-verify` and `privilege-scoped-relay`.
   - Expect no artifact to be added or removed, so still 42 artifacts. `protocol-v4.json` is not installed.
2. **Generate the per-host scripts** the same way as `/mnt/work/worktrees/omarchy-auth-prompts/unify-ordinary-ssh-touch/.privilege-build/rollout-9122e4b/`: `payload.tgz`, an `install.sh` with pinned hashes and staging `manual-rollout-<commit>`, and `rollback.sh`. The owner reviews them.
3. **Install root on targets first, with the flag absent everywhere.** Install basement first (target only), then Legion and main. Each install verifies all hashes, proves zero committed jobs and keeps the generation. Hold Asus back for P10.
4. **Install the user release** (`make install`) on the same machines. A client using `--only-key` needs its target's root from step 3.
5. **Check v2 regression with the flag off.** Run P11 on Legion→basement, main→basement and main→Legion. Each must pass as on 2026-11-14.
6. **Run P10, the gate order.** Choose a route whose seat still runs `9122e4b` (Asus). Raise `seat_key_choice` on its target. Expect it to fail closed with no command run. Lower the flag, the route works again, then install Asus.
7. **Raise the flag one route at a time:** Legion→basement first, then main→basement, then main→Legion.
   - Raising it is a root-policy change on the target. Make it with the same lifecycle procedure as Legion's Nov 13 policy refresh, after `quiesce` reports zero committed jobs.
   - Any request in flight is refused when the policy file changes.
8. **Run the physical cases on each flagged route.** Use no `pkexec` pending and an empty `auth-turn list`, and say before each step that the key will be used.
   - P1: 0406 alone, hint 0406. Expect a PIN and one touch, and journal stage 21 `used=0406 tries=1`.
   - P2: 0406 alone, hint 0407. Expect two touches and `used=0406 tries=2`. Record the timing. The card stays on "Touch your security key"; Task 12 explains why.
   - P3: 0407 alone, both hints.
   - P4: `OMARCHY_PRIVILEGE_SSH_KEY=0407` with 0406 plugged in. Expect a refusal after one try.
   - P5: record per model whether `NO_CREDENTIALS` comes before or after the touch.
   - P9, one-key case only: plug a second key in mid-flow. Expect it to fail closed with stage 22. The card shows "Approval failed", not the Phase 2 text.
   - P11: run again with the flag on.
   - P6 to P8 and the U cases belong to Phases 2 and 3.
9. **Rollback.** Lowering the flag through the same policy procedure returns the route to v2. Root rollback uses each host's `rollback.sh`. The Phase 3 removal release ends rollback.
10. **Record** the hashes, flag state and P-case results in a new `docs/proof/` record, `docs/architecture/remote-privilege-deployment.md` and `machines/*.md`.

---

## Self-review notes

- **Spec coverage.**
  - v4 codecs, parity and the negative, downgrade and replay vectors: Tasks 1-3 and 7.
  - Policy flag and strict parser: Task 4.
  - Narrowing: Task 5.
  - The target writes the exact sorted set: Task 6.
  - Membership in target, launcher and seat: Tasks 6 (target signing path), 7, 8 and 10.
  - Seat sequence, timing, device count and identity, mutex and PIN: Task 9.
  - Context wire and card: Tasks 8, 11 and 12.
  - Rollback with requests pending: Task 7.
  - Docs: Task 13.
  - Gates and rollout: Task 14.
- **Deliberate deviations, each explained in its task:**
  - A signed `hint_key` in v4.
  - The lease keeps its key for the transport.
  - v4 lives in the v2 Python module.
  - `protocol-v4.json` is not installed.
  - The device identity has no AAGUID, because that needs CTAP `getInfo`.
  - "Touch again" and "Approved with key" are deferred.
  - Pending v4 requests are refused on a flag change, not finished.
  - One claimed PIN serves every handle try in one approval and is wiped once when signing ends, on every exit path (Task 9). The spec says "after each attempt"; a retry needs the same PIN, and re-asking would cost a PIN entry per wrong guess. The PIN stays in root memory at most until the approval deadline.
  - `used_key` is carried in the hardware-signed `PAP\x04` record, not in the target's signed `StatusOutcome`, which has no key field (`status_protocol.hpp:32-38`). Tests check the record (Task 7). Adding the key to the outcome would widen the status protocol beyond Phase 1.
  - The authentication turn is held by the existing Python session around the whole `sign_approval` call (`lib/privilege_root_seat_session.py:42-50`). The retries happen inside that call, so the turn needs no change.

## Complexity budget

Added 2026-12-01 when a link in this plan was renamed. The plan was written and finished before budgets were required, so the planned numbers are not recorded.

| Item | Budget | Planned | Over by | Reason |
|---|---|---|---|---|
| New modules or packages | 0 | 0 | 0 | |
| New external services or daemons | 0 | 0 | 0 | |
| New protocols or wire formats | 0 | 0 | 0 | |
| New abstraction layers or wrappers around a framework | 0 | 0 | 0 | |
| New lines, estimated | unset | 0 | 0 | |

## Library search

not needed: this edit only renames a link in a finished plan
