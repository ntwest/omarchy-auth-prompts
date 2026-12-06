---
kind: spec
status: retired
owner: ntw
created: 2026-11-14
last_verified: 2026-11-14
---

# Choose the security key at signing time, and probe silently only for SSH login

> **Retired 2026-12-05.** This describes the privilege broker, seat signer or patched OpenSSH, whose source was removed in commit 9955e36. Links into `lib/`, `bin/`, `privilege/` and `ssh/seat-agent/` point at files that no longer exist; read them at commit 5b8b864. Seat SSH signing and remote approval now live in remote-approval: `/mnt/work/projects/remote-approval/docs/architecture/README.md`. Current state here: [the retirement plan](../../../plans/2026-11-29-legacy-privilege-retirement.md).

Root approval should stop guessing the plugged-in key before the request. The target's challenge names every enrolled key of the route. The seat signs with whichever of those credentials the plugged-in key holds. The target accepts a receipt from any key in the list, and the signed outcome names the key that was used.

The work comes in three phases:

1. **Phase 1.** A new protocol version, v4. With one key plugged in, the seat tries each allowed key handle through the existing OpenSSH signing path. Membership checks replace equality checks. The launcher's current key guess stays as the first handle to try.
2. **Phase 2.** Touch-to-choose when two or more enrolled keys are plugged in. It is gated on a physical `authenticatorSelection` test and on root-recorded device identity.
3. **Phase 3.** The silent login probe in `security-key-present`, then removal of the YubiKey serial and `plugged_key`.

Root approval does not get weaker. Only keys enrolled for the route can approve. Every approval still needs a PIN and a touch. The signed outcome still names the key.

Phase 1 is in source and unit tests.

The [remote privilege architecture](../_archive/retired-privilege-20261201/architecture/remote-privilege.md) describes what was built.

One PIN serves every handle try.

`used_key` is on the hardware-signed approval record.

`StatusOutcome` has no key field.

Nothing in this spec is installed.

`seat_key_choice` is off.

Phases 2 and 3 are not built.

The 2026-11-14 review covered the previous draft.

It does not cover this text, so this file stays a draft.

## Owner decisions

| # | Decision |
| --- | --- |
| 1 | A touch-only credential is optional for each key, depending on what the key can do: FIDO2 with PIN or built-in verification, FIDO2 touch-only, or U2F-only. |
| 2 | The key is chosen at signing time. The YubiKey serial is dropped. The silent probe stays only for choosing the SSH login identity. |
| 3 | The names are `security-key-present` and `~/.ssh/security-keys`. |
| 4 | With two or more enrolled keys plugged in, the user touches once to choose a key, enters the PIN for that key only, then touches it again to sign. A preference order in root policy can replace the choosing touch. With one key plugged in, the user enters a PIN and touches once. |
| 5 | Physical tests use the U2F-only key now and a USB-A key of unknown model when it arrives. |
| 6 | U2F-only keys are in scope for touch-only SSH login with `ecdsa-sk` only. They are never used for root approval. |
| 7 | Signature-counter increments from silent checks are accepted. Results are cached per plug-in. |
| 8 | The approval card states each step plainly. Touch-to-choose appears only with two or more enrolled keys. |
| 9 | The preference order lives in root policy. |
| 10 | Root keeps copies of the touch-only handles for identifying devices. |
| 11 | CTAP 2.0 keys without `authenticatorSelection` use libfido2's touch fallback. |
| 12 | A route allows at most 8 keys. |
| 13 | v1/v2 are removed one month after every route runs v4, or after the physical test matrix passes, whichever the owner confirms first. |
| 14 | The generic "Security key PIN" label is accepted when the key is not yet known. |
| 15 | A choosing timeout offers "Press Enter to try again". |

## Current state

### Vendor assumptions

| Place | Assumption | Evidence |
| --- | --- | --- |
| `lib/yk_serial.py` | Reads the key serial with a Yubico vendor command, `READ_CONFIG` (`0xC2`), after checking for USB vendor `1050` | `lib/yk_serial.py:20-22`, `30-42`, `183-209` |
| `lib/yk_has_cred.py` | Picks the login key file by AAGUID plus an optional serial from `~/.ssh/yubikey-aaguids` | `lib/yk_has_cred.py:1-9`, `50-68`, `100-107` |
| `lib/plugged_key.py`, `lib/privilege_ssh_client.py` | The launcher guesses the key by serial before the request, defaulting to `0407` | `lib/plugged_key.py:43-87`; `lib/privilege_ssh_client.py:769`, `807-841` |
| `lib/keys.py` | The plug record stores `serial` | `lib/keys.py:47-49`, `206-223`, `249-260` |
| `privilege/native/seat_hardware_signer.cpp` | The signer accepts only the labels `0406` and `0407` | `seat_hardware_signer.cpp:417-424` |
| `privilege/native/seat_context_socket.cpp` | The context requires a 4-byte label of `0406` or `0407` | `seat_context_socket.cpp:309-322`, `658` |
| `ssh-askpass/plugin/PrivilegeModel.js` | The card accepts only `0406` and `0407` | `PrivilegeModel.js:85` |
| `ssh/install_touch_ssh.py`, `ssh/touch-only/*` | Map file named `yubikey-aaguids`, with Yubico comments | `ssh/install_touch_ssh.py:28-30`, `168` |
| `lib/key_recovery.py` | The USB reset accepts only Yubico `1050:0406` on one tested port. This is deliberate and stays. | `lib/key_recovery.py:33-43` |

### Routes are per triple; both keys share one route

A route is one requester, target and seat triple. Both owner keys share its `route_id`.

`EnrolledRoutes.select` looks up `self._routes[(requester, target, seat)]` and then checks that the key is in `route.allowed_fingerprints` (`lib/privilege_enrollment.py:282-296`). Enrollment holds twelve routes: four requester/target machines times three seats (`docs/architecture/remote-privilege-deployment.md:24`). Root policy stores the key set as `RouteEnrollment::allowed_keys` (`privilege/native/broker.hpp:97-106`). The parser accepts `selected_key` and `allowed_keys` per route (`privilege/native/broker.cpp:1651-1690`).

### Each job is still held to one key

Commit `9122e4b` is installed. It passes the key of the route lease into each job:

- `Launcher::prepare_job` takes the key (`privilege/native/launcher.cpp:1537-1548`). So does `prepare_onward_job` (`launcher.cpp:1662`). Both write it to the challenge's `selected_key` (`launcher.cpp:1620`, `1760`).
- `receipt_key_matches_job` requires the receipt key to equal the job's key (`launcher.cpp:1470-1474`). It is used at `launcher.cpp:1960`.
- `Broker::interactive_scope_selected_key_internal` returns the lease key (`privilege/native/broker.cpp:4271-4294`).

With these changes, Legion→basement, main→basement and main→Legion all passed with key 0406 on 2026-11-14 (`docs/proof/2026-11-13-unified-ssh-touch-rollout.md:119-131`).

The key is still guessed before the request. With both keys plugged in, the launcher keeps the `0407` default.

### The seat signs only v2 records, with one handle

- The seat decodes only v2 challenges (`privilege/native/root_seat_admission_controller.cpp:50`, `365`).
- It claims the PIN (`root_seat_admission_controller.cpp:385`), then calls `signer.sign(record, pin, guard)` once (`:401`) and encodes a v2 record (`:412`).
- `RootSeatHardwareSigner::sign` takes `hardware_mutex_` (`seat_hardware_signer.cpp:396-398`). It maps `selected_key` to a label and handle (`:408-436`) and runs the helper with a flat `maximum_signing_time` of 120 s (`:38`, `:438`).
- The helper accepts purposes 4 and 7 only (`privilege/crypto/approval-helper.c:526`). It reports only failure diagnostics on its diagnostic fd (`approval-helper.c:473-480`).
- The approval deadline defaults to 120 s (`privilege/native/types.hpp:155`).
- The signed outcome already carries the key. `approval_record_for` copies `selected_key` (`privilege/native/target_exchange_wire.cpp:288`). `canonical_approval` requires it to be non-empty (`:299`). Decoding restores it (`:851`). See `types.hpp:193-213`.

## Phase 1: protocol v4, the seat tries the allowed handles

### Protocol v4

Ship v4 first. It is the onward form and copies `ChallengeV2` (`types.hpp`) field for field, except that `selected_key` becomes `allowed_keys`.

- **`allowed_keys`.** A non-empty, strictly sorted, duplicate-free list of at most 8 fingerprints. It is covered by the challenge digest and has a new purpose byte and domain string.
- **Approval record v4.** Names `used_key` and the v4 challenge digest. It replaces `selected_key` in the record and in the signed outcome (`target_exchange_wire.cpp:288`, `851`).
- **Direct challenges.** A direct v3 is added only if a direct seat signing path exists. Today the seat signs only v2 (`root_seat_admission_controller.cpp:50`).
- **No cross-version use.** v1/v2 records keep their meaning. A v4 record cannot satisfy a v2 check, because the magic and purpose differ.

### Which keys the list may name

- The target writes its route's `allowed_keys` exactly, sorted.
- **`OMARCHY_PRIVILEGE_SSH_KEY`** (`lib/privilege_ssh_client.py:769`) narrows the list to that one key. It must be a member of the route's set. It never widens the set. An unknown label refuses.
- The list is never derived from the plugged-in key.

### Seat signing in Phase 1

The seat checks the verified v4 challenge before using the PIN:

- The list equals its own policy's `allowed_keys` for that route, or is a single member of it.
- Every listed fingerprint has a root-owned handle.

With exactly one FIDO device present, `RootSeatHardwareSigner` tries the handles in order. The session hint's key goes first; that is the launcher guess, kept until Phase 3. The rest follow in list order. Each try is the existing helper and OpenSSH sign path, run once, with no new libfido2 code.

**A wrong handle costs a touch.** Run 1 on Legion asked the 0406 device to sign with 0407's handle. It failed with `seat-hardware stage=7 error=-4` (`docs/proof/2026-11-13-unified-ssh-touch-rollout.md:125`):

- Stage 7 is `DIAGNOSTIC_SIGN` (`approval-helper.c:479`).
- `-4` is `SSH_ERR_INVALID_FORMAT`. OpenSSH maps any general provider error to it, `FIDO_ERR_NO_CREDENTIALS` included (`sk-usbhid.c:712-725`; `ssh-sk.c:354-368`). The log does not name the FIDO error.
- The owner reported touching the key before the failure. That report was relayed by the coordinator and is not in the proof record.

For a PIN-verified assertion, then, the YubiKey asked for presence before it answered that it holds no credential. **Unverified:** whether this is required by CTAP 2.1 or is a firmware choice. Physical case P5 records it per model.

So in Phase 1, a wrong first handle costs the owner one extra touch and one more PIN-token exchange to the same key. A correct PIN costs no retry. The launcher guess makes the first handle right in the common case.

**When the seat moves to the next handle:**

- The helper failed at `DIAGNOSTIC_SIGN` with `-4`.
- No signature was produced. A successful try ends the loop, so at most one signature exists.
- The deadline still leaves time for one touch.

**When it stops without trying another handle:**

- A wrong PIN: `SSH_ERR_KEY_WRONG_PASSPHRASE`, which OpenSSH maps from `PIN_INVALID`.
- Cancellation, the deadline, or any other stage or code.

`-4` also covers other general errors. A try caused by such an error costs one touch and cannot approve with a key outside the list.

**With two or more FIDO devices in Phase 1,** the seat tries only the hinted handle, as today. OpenSSH then chooses by touch, because `sk_sign` with a PIN uses `sk_probe(NULL…)` (`sk-usbhid.c:1164-1165`). Phase 2 replaces this.

### Seat steps, state and timing

The seat runs one sequence per request:

| Step | Phase 1 | Phase 2 adds |
| --- | --- | --- |
| Admit | Verify the v4 challenge and the list against policy. Take the authentication turn (`lib/privilege_root_seat_session.py:42-50`). | Count candidates |
| Choose | — | `authenticatorSelection` to every candidate. Record the chosen device's identity. |
| PIN | `claim_pin` (`root_seat_admission_controller.cpp:385`) | The PIN goes to the chosen device only |
| Check | — | PIN-backed `up=false` check on the chosen device |
| Sign | Try the handles in order | Sign with the checked handle on the chosen device |
| End | Wipe the PIN, release the mutex and the turn, send the record or the refusal | Same |

**State.**

- `hardware_mutex_` (`seat_hardware_signer.cpp:398`) and the authentication turn are held from Admit to End, through every retry.
- The PIN buffer is wiped after each attempt, as `WipePin` does now (`root_seat_admission_controller.cpp:393`).
- After a wrong PIN, the card returns to the PIN step for the same device. The chosen identity is kept and checked again.

**Progress.** The seat signer sends card updates before each touch through the popup service: "touch", "touch again", "choose", "PIN for key N". Phase 1 needs no helper change for this. The Phase 2 helper role reports steps on a new progress fd, one fixed-size record per step, with no secrets.

**Cancellation.**

- The cancellation guard is checked between steps and before each helper run (`root_seat_admission_controller.cpp:390-401`).
- A cancel during Choose sends `CTAPHID_CANCEL` to every blinking key.
- A cancel during signing works as it does today.

**Timing.**

- Each step receives the time left before the approval deadline. The flat 120 s helper limit becomes the smaller of 120 s and the time left (`seat_hardware_signer.cpp:38`, `438`).
- Choose rounds are bounded by the number of candidates. Unplug restarts are bounded at two.
- When no time is left for one touch, the request ends as expired. The turn is released on every exit.

### Pinning the session to one device

When a session starts, the seat records the device's identity:

- the hidraw node's USB sysfs path, `busnum:devnum` and boot id, which `lib/keys.py:123-138` computes the same way;
- the USB VID and PID;
- the AAGUID from `getInfo`, which needs no PIN;
- the USB serial string, if it is not empty.

The seat checks this identity again before sending the PIN and before signing. It also requires the FIDO device count to be unchanged.

Any difference fails closed with "The security key changed. Start the request again." That includes a second key plugged in during a one-key flow. No PIN is sent after a mismatch.

### Target, launcher and seat checks

- **Target `approve_target`.** `used_key` must be in the challenge's list and in the route's current `allowed_keys`. The signature must verify against that key's enrolled public key, with presence and verification both set. The helper already requires both flags (`approval-helper.c:465`).
- **Launcher.** `receipt_key_matches_job` (`launcher.cpp:1470-1474`, used at `:1960`) becomes a membership check against the job's v4 list.
- **Seat.** Before signing, `used_key` must be in the verified challenge's list and in the seat's own route policy, and the list must pass the rule above.
- **Signed outcome.** It names `used_key`. Tests check that the outcome key equals the record's `used_key`.

### Inbox registration and seat inbox mappings

Under v4, the lease carries no key.

- The registration challenge, relay discovery and controller claim carry a digest of the route's `allowed_keys` or the narrowed single key. They no longer carry the lease key.
- `SeatInboxSupervisor` keys one controller on the route and that digest.
- `bind_seat_inbox_target_generations` keeps one generation for every allowed key's mapping, as `9122e4b` requires.
- **To settle with the borrowed-transport spec** (`docs/specs/2026-11-13-unified-ssh-touch-design.md`): the master verifier binds the SSH transport to a key. Under v4, the transport needs no tie to the approval key.

### The card in Phase 1

v1/v2 cards are unchanged. A v4 card does not name a key before signing, because the seat may try more than one.

| Moment | Text |
| --- | --- |
| PIN | Prompt label "Security key PIN", with the existing tries line |
| Touch | "Touch your security key" |
| Second handle | "Touch your security key again to try key 0407" |
| Approved | Details add "Approved with key 0407" |

Details also list "Allowed keys: 0406, 0407".

The context wire needs a new version. It carries an empty selected label and a list of up to 8 labels, each at most 16 bytes, instead of the fixed 4-byte label (`seat_context_socket.cpp:309-322`, `658`). `PrivilegeModel.js:85` accepts that form for v4 only.

### Version gating, rollout and rollback

The gate is manual. A v4 route needs a new policy field, `seat_key_choice: true`, on the target.

- **Every target must accept the field first.** The root policy parser rejects unknown route fields (`broker.cpp:1651-1690`). The field may appear in a machine's policy only after that machine runs a broker that accepts it.
- **Then the seat must be upgraded.** The owner raises the field for a route only after its seat runs v4.
- **A wrong order fails closed.** An old seat refuses the unknown purpose byte. Every request on that route then fails and no command runs. This blocks service but grants nothing.
- **Phase 2 adds an automatic check.** The seat's signed boot proof, which targets already verify (`privilege/native/seat_boot_proof.hpp`), gains a list of supported versions. The target issues v4 only when the list names it.

Rollout order: targets accept the field, then seats run v4, then the field is raised route by route.

Rollback means lowering the field; the target then issues v2. Rollback stays possible only while v2 code, `plugged_key` and the launcher guess remain. It ends with the Phase 3 removal release.

### Change surface

- **Python:** `lib/privilege_protocol.py`, `lib/privilege_protocol_v2.py` and a v4 module; `lib/privilege_challenge.py`, `lib/privilege_challenge_v2.py`; `lib/privilege_seat_v2.py`; `lib/privilege_popup_verifier.py`; `lib/privilege_popup_card_wire.py`; `lib/privilege_popup_admission_wire.py`; `lib/privilege_ssh_client.py` for the override rule.
- **Schemas:** a new `privilege/protocol-v4.json`, alongside `protocol-v1.json` and `protocol-v2.json`.
- **Native:** `types.hpp`; the challenge and record codecs; `target_exchange_wire.cpp`; `launcher.cpp`; `broker.cpp` (policy parser and lease); `broker_server.cpp` (`approve_target`, inbox registration); `root_seat_admission_controller.cpp`; `seat_hardware_signer.cpp`; `seat_context_socket.cpp`; `seat_inbox_supervisor.cpp`; `seat_service_configuration.cpp`; the popup admission records.
- **Card:** `ssh-askpass/plugin/PrivilegeModel.js`, `ssh-askpass/privilege-plugin/`.
- **Tests:** Python and C++ golden-vector parity tests for every new record.

### Why approval does not get weaker

- **The set is fixed by root.** The list is the route's root-enrolled `allowed_keys`, or one member of it. The target checks receipts against its own policy, and the seat checks the list against its own policy. Neither side can add a key. Since `9122e4b`, any allowed key could already open a lease, so v4 adds no new key.
- **The same factors are required.** Approval credentials stay resident, `verify-required` and credProtect level 3. The helper still requires presence and verification flags.
- **The same binding holds.** The record binds the challenge digest, which includes the list, along with the nonce, request and route. It names the key that signed.
- **The PIN reaches one key.** In Phase 1 with one device, it goes only to that device. In Phase 2 it goes only to the chosen device.

## Phase 2: touch to choose between two or more enrolled keys

### Prerequisites

1. **Root-recorded device identity.** Today root records no AAGUID. `/etc/omarchy-privilege/handles/` holds only credential handles (`seat_hardware_signer.cpp:430-434`). Root enrollment must record each approval key's AAGUID from `getInfo`, which needs no PIN. Where a key has a touch-only credential, enrollment also keeps a root-owned copy of it under `/etc/omarchy-privilege/probe-handles/<label>`, per decision 10.
2. **A physical test of `authenticatorSelection`.** It is CTAP 2.1 command `0x0B`. Case P6 must show that both owner keys answer it before Phase 2 ships. Older keys use libfido2's touch fallback, per decision 11.

### Candidates

A plugged-in device is a candidate for choosing if it meets all of these:

- It is FIDO2 with PIN or built-in verification.
- Its AAGUID matches one recorded for a key in the list.
- The root-owned touch-handle probe, run without a PIN, has not shown it to hold none of the listed keys.

Touch-to-choose runs only with two or more candidates. A preference order in root policy (decision 9) skips the choosing touch when probes identify every candidate.

**Remaining exposure, stated plainly.** A PIN-capable key that is not enrolled can still be a candidate. That happens when it has the same AAGUID as an enrolled key and no touch-only credential tells them apart. If the owner touches it, it receives the PIN once. A wrong PIN there costs that key one try. Recording a touch-only credential for each enrolled key removes this case.

### The helper role and the device-pinned signature

A new `privilege-sign` role does three things through libfido2, all on the chosen device:

- selection;
- the PIN-backed `up=false` check, with every listed handle in the allow list;
- the signature, made by calling the provider with a `device` option.

`sshsk_sign` passes no options today (`ssh-sk.c:641-691`, `opts` is `NULL` at `:650`). `sk_sign` already honors `device` (`sk-usbhid.c:1163-1164`), so a small change to `approval-helper.patch` is needed.

**Unproven.** The PIN-backed check has not run on these keys. It costs a second PIN-token exchange. Cases P7 and P8 test it.

This expands the reviewed surface. It needs new argument forms in the `argc` dispatch (`approval-helper.c:543-559`), a `--capabilities` field, `privilege/crypto/upstream.lock` if libfido2 is linked directly, `build-reviewed.sh`, and a fresh review.

### The card in Phase 2

With one candidate, the card is the Phase 1 card. With two or more:

| Step | Status line | PIN field | Keys |
| --- | --- | --- | --- |
| 1. Choose | "Two security keys are plugged in — touch the one you want to use". With three or more: "3 security keys are plugged in — touch the one you want to use". | Hidden | All candidates blink |
| 2. PIN | "Key 0406 chosen" | "PIN for key 0406", with that key's tries line | None blink |
| 3. Approve | "Touch key 0406 again to approve" | Hidden | 0406 blinks |

Other states:

| State | Card |
| --- | --- |
| Wrong PIN | "Incorrect PIN. Try again.", with the chosen key's tries line. The card never moves to another key. |
| PIN blocked after three wrong PINs | "Key 0406 is locked after three wrong PINs. Unplug it and plug it in again." The request ends. |
| Key has no PIN set | "Key 0406 has no PIN. Set one with fido2-token -S, then try again." The request ends. |
| Built-in verification, no PIN | "Scan your finger on key 0406", matching `polkit-dialog/PolkitModel.js:110` |
| Touched key holds no listed credential | "This key is not enrolled for this command. Touch another key." Back to step 1 without that key. |
| No touch before the choosing timeout (30 s, never past the deadline) | "No key was touched. Press Enter to try again, or Escape to cancel." |
| A second key is plugged in during the PIN step | "The security key changed. Start the request again." The request ends. |
| The chosen key is unplugged | "Key 0406 was removed. Touch the key you want to use." Back to step 1, at most twice. |
| Deadline during choose or PIN | The existing "Approval expired. This request can no longer be approved." |
| Cancel | The existing "Request cancelled". During choose, every blinking key is cancelled. |
| Updates out of order or repeated | The card applies phase changes in sequence order only. The label is set once, from the list. Other updates are ignored. |
| The popup restarts mid-request | The seat ends the request with "Request cancelled" and sends no PIN. It never resumes a half-chosen state. |

The local Polkit card is not affected.

## Phase 3: the login probe, then removal

### `security-key-present` replaces `yk-has-cred`

| Key type | Login credential | Silent probe | Root approval |
| --- | --- | --- | --- |
| FIDO2 with PIN or built-in verification | Optional touch-only `ed25519-sk` or `ecdsa-sk` | CTAP2 `getAssertion`, `up=false`, no PIN | Yes |
| FIDO2 touch-only | `ed25519-sk` or `ecdsa-sk` | Same | No |
| U2F-only | `ecdsa-sk` only | U2F authenticate, check-only (`0x07`) | Never |

**Detection.** The key type comes from `fido2-token -I`, which the gate already runs (`lib/gate.py:250-257`). Add a parse of its versions line.

**Approval credentials cannot be probed.** They are `verify-required`, and OpenSSH sets credProtect level 3 for that flag (`sk-usbhid.c:917-940`; `plans/ssh-mesh-design.md:25`, `58`). The touch credentials can be probed (`README.md:101-102`).

**Probe replies.**

| Probe | Present | Absent | Anything else |
| --- | --- | --- | --- |
| CTAP2 `getAssertion` | status `0x00` with the UP bit clear | `0x2E` | unknown |
| U2F check-only (APDU `00 02 07 00`) | SW `6985` | SW `6A80` | unknown |

Unknown never matches and is never cached.

**Implementation.** The transport is `lib/ctaphid.py`, taken from `lib/yk_serial.py:75-180`, with keepalive skipping added. The parser is an extension of `lib/sshkey.py:71-99` that returns `application`, `flags` and the handle.

**The map, `~/.ssh/security-keys`.** Each line is `<label> <keyfile>`. Files with flag `0x04` set are never probed.

**When probes run.** Only inside the ssh's active turn, under the `flock`, with the early exits of `lib/yk_has_cred.py:88-91` kept. Results are cached per plug-in by public key fingerprint.

OpenSSH already sends the same `up=false` probe on every touch-only login (`sk-usbhid.c:377-418`, `466-496`).

### Removal

The removal release does four things:

- deletes `yk_serial.py`, `plugged_key.py`, `_plugged_key_route`, the old map reader, the `yk-has-cred` alias and the plug-record `serial` fields;
- removes v1/v2 issuing, per decision 13;
- updates `lib/privilege_install.py:108-109`;
- ends rollback to v2.

## Safety rules

- **One turn for the whole sequence.** Every key operation runs inside one authentication turn. Nothing runs while a `pkexec` is pending (`skills/security-keys/SKILL.md:19-53`).
- **Lock first.** Take the `flock` before the first frame, or give up.
- **The PIN goes to one device per request.** It is never sent to a device chosen from user-writable state.
- **Fail closed on device change.** Any identity or count change ends the request.
- **Tests never open real devices** (`lib/keys.py:55-61`).
- **No secrets anywhere.** No handle, credential ID, client data or PIN material in logs, events, caches or progress records.

## Test plan

### Automated tests

- **v4 codecs.**
  - Round trips, with Python and C++ golden vectors that match.
  - List decoding refuses unsorted, duplicate, empty and longer-than-8 lists. Fuzz the list decoder.
  - Downgrade and replay: a v4 receipt against a v2 challenge, a v2 receipt against v4, and a v4 record replayed under another route or nonce. All refuse.
- **Policy.**
  - An old target's strict parser rejects `seat_key_choice`, so set it only after the upgrade.
  - The new parser accepts it.
  - No v4 is issued without it.
  - Turning the flag off with requests pending lets the pending v4 requests finish or expire, and issues v2 for new ones.
- **List rules.**
  - The target writes the exact route set.
  - The override narrows the set to one member. An unknown label refuses.
  - The seat refuses a list that differs from its policy.
  - `approve_target` refuses a `used_key` outside the list or removed from policy since issue, and a signature missing presence or verification.
  - The launcher check is a membership check.
  - The outcome key equals the record's `used_key`.
- **Seat sequence with a fake signer.**
  - The hinted handle goes first.
  - A `-4` at `DIAGNOSTIC_SIGN` tries the next handle.
  - A wrong PIN, a cancel or another code stops.
  - At most one signature is produced.
  - The helper limit equals the time left.
  - A device-count or identity change fails closed.
  - The mutex and the turn are released on every exit.
- **Context socket.** Round trip with an empty label and a label list.
- **Card model** (`ssh-askpass/plugin/test-privilege-model.js`, `tests/fixtures/auth-card/tst_auth_card.qml`).
  - The Phase 1 v4 texts.
  - The Phase 2 steps and every state in the table.
  - Repeated and reordered updates.
  - Cancellation during choose.
  - The v2 payload renders exactly as before.
- **Login probe.** Fake authenticators in `FakeSystem` (`tests/conftest.py:77-137`):
  - CTAP2 and U2F replies.
  - Two keys with the same AAGUID are told apart.
  - A U2F key never matches an `ed25519-sk` file.
  - The cache holds results per plug-in.

### Physical tests

Run each step with no `pkexec` pending and `auth-turn list` empty. Say before each step that the key will be used.

| # | Case | Expect |
| --- | --- | --- |
| P1 | v4, 0406 alone, hint 0406 | PIN and one touch. "Approved with key 0406". |
| P2 | v4, 0406 alone, hint 0407 | The first try, with the 0407 handle, fails. The card shows "Touch your security key again to try key 0406". The 0406 handle signs. The touch count and timing are recorded. |
| P3 | v4, 0407 alone, both hints | As P1 and P2 |
| P4 | Override `OMARCHY_PRIVILEGE_SSH_KEY=0407` with 0406 plugged in | Refused after one try. No second handle is tried. |
| P5 | Record for each model whether `NO_CREDENTIALS` comes before or after the touch for a PIN-verified assertion | Recorded |
| P6 | `authenticatorSelection` (`0x0B`) on 0406 and 0407 | Both answer. This gates Phase 2. |
| P7 | PIN-backed `up=false` check, own and other handle | Returns the held credential with no touch and no blink |
| P8 | Two keys, touch-to-choose | Three card steps. PIN to the chosen key only. The other key's tries are unchanged. |
| P9 | Plug or unplug a key mid-flow, in the one-key and the two-key case | Fails closed with the stated text |
| P10 | Gate order: flag raised before the seat upgrade on a test route | Fails closed and no command runs. Lowering the flag restores the route. |
| P11 | End to end, all three tested routes, after each phase | Pass |

**U2F-only key, available now.** Use a throwaway application and a scratch directory. The key never takes part in root approval.

| # | Step | Expect |
| --- | --- | --- |
| U1 | `fido2-token -I` | Versions show only `U2F_V2` |
| U2 | Enroll with `ssh-keygen -t ecdsa-sk -O application=ssh:u2f-test` | Succeeds |
| U3 | Enroll with `-t ed25519-sk` | Refused. The error is recorded. |
| U4 | Check-only probe, own handle | `6985`, no blink |
| U5 | Check-only probe, another key's handle | `6A80` |
| U6 | `security-key-present` | Offers the U2F file only when that key is present |
| U7 | U2F key and 0407 together | Each file matches its own device |
| U8 | Root enrollment of the U2F key | Refused |

**The USB-A key, when it arrives.** Run P1 to P9 and P6 with it. If it is the same model as an existing key, run the same-AAGUID cases as well.

## Docs to update

- `docs/architecture/remote-privilege.md`: v4, the list and `used_key`.
- `docs/architecture/authentication-ui.md`: the card states.
- `docs/architecture/remote-privilege-deployment.md`: flag state per route.
- `README.md:113-131`: adding a key, with no serial or `ykman`.
- `machines/*.md`: flag and version per machine.
- `skills/security-keys/SKILL.md`: see follow-up 2.

## Follow-ups found while writing this spec

1. **`install.py:836` skips every current map line.** `compare_yk_has_cred` keeps only two-column lines, and every current line has a serial (`install.py:819-848`).
2. **The skill contradicts the code.** `skills/security-keys/SKILL.md:55-57` says not to read which key is plugged in. The launcher and the login helper both do that inside a turn.
3. **The PIN advice names a Yubico tool.** `polkit-dialog/PolkitModel.js:707` suggests `ykman fido access change-pin`. Use `fido2-token -S`.

## Open questions for the owner

1. What is the USB-A key's model? Is it the same model as an existing key?
   **Answered by the owner on 2026-11-13, recorded in the shared project note:** the third key is a YubiKey 5 Nano (USB-A), kept in omarchy-asus-l203m. It must work like 0406 and 0407.
2. Is one extra touch acceptable in Phase 1 when the launcher guess is wrong? The alternative is to ship Phase 1 only together with the Phase 2 PIN-backed check.
3. Should Phase 2's automatic version gate in the boot proof be required before any route is flagged, or is the manual gate enough for the owner's four machines?

## Deviations recorded during Phase 1 planning

The [Phase 1 plan](../plans/2026-11-14-key-choice-phase-1.md) departs from this spec in these ways, by controller ruling on 2026-11-14:

- **One PIN for every handle try.** "Seat steps, state and timing" says the PIN buffer is wiped after each attempt. Instead, one claimed PIN serves every handle try in one approval, and it is wiped once when signing ends, on every exit path. A retry with the next handle needs the same PIN; asking again would cost the owner a PIN entry per wrong guess. The cost is that the PIN stays in root memory at most until the approval deadline, not per attempt.
- **`used_key` is in the approval record, not the signed outcome.** "The seat signs only v2 records" and "Target, launcher and seat checks" say the signed outcome names the key. The target's signed result, `StatusOutcome` (`privilege/native/status_protocol.hpp:32-38`), has no key field; lines 288 and 851 of `target_exchange_wire.cpp` are the approve request. Phase 1 carries `used_key` in the hardware-signed `PAP\x04` approval record, and tests check that record. Adding the key to `StatusOutcome` would widen the status protocol beyond Phase 1; status replies do not name the key.

## Adversarial Review

**Date:** 2026-11-14. **Reviewer:** one independent design reviewer. **Scope:** the previous draft of this spec. Each finding and its resolution:

| # | Severity | Finding | Resolution |
| --- | --- | --- | --- |
| 1 | High | The draft claimed root records an AAGUID at enrollment. It does not, so a non-enrolled PIN-capable key could receive the PIN. | Root-recorded AAGUID and touch-handle copies are now a Phase 2 prerequisite. The remaining same-AAGUID exposure is stated in "Candidates". |
| 2 | High | Choose, PIN and sign need a multi-step seat state machine. | Added "Seat steps, state and timing": steps, progress events, the held device, the mutex, cancellation. |
| 3 | High | The session must be pinned to the chosen device. | Added "Pinning the session to one device", which fails closed on any change, including a second key plugged in. |
| 4 | High | The reviewer claimed routes are per key. | **Rejected.** `lib/privilege_enrollment.py:282-296` selects one route per requester, target and seat. Enrollment has twelve such routes (`docs/architecture/remote-privilege-deployment.md:24`). Both keys share the `route_id`. The spec now says this, requires the list to equal the route's set, and defines `OMARCHY_PRIVILEGE_SSH_KEY` as narrowing only. |
| 5 | Medium | Stale "in progress" wording and citations. | Removed. Citations retargeted to the installed `9122e4b` lines. |
| 6 | Medium | The signed outcome already carries the key. | Stated, with a rename to `used_key` and a test. |
| 7 | Medium | The seat signs only v2. | v4 ships first. v3 only if a direct seat path exists. |
| 8 | Medium | The full change surface was missing. | Added "Change surface" and parity tests. |
| 9 | Medium | The seat must check membership and list equality itself. | Added to "Seat signing in Phase 1" and to "Target, launcher and seat checks". |
| 10 | Medium | Flag gating was not enforced by code. | Manual gate stated, with its fail-closed denial-of-service consequence and the strict-parser ordering. The boot-proof gate is added in Phase 2. Open question 3. |
| 11 | Medium | Rollback. | The launcher guess and `plugged_key` stay until the removal release, where rollback ends. A test for turning the flag off with pending requests was added. |
| 12 | Medium | `0x0B` is CTAP 2.1. | Physical gate P6. The fallback for older keys is decision 11. |
| 13 | Medium | Timing. | Per-step deadline, bounded loops, the turn held for the whole sequence, release tested. |
| 14 | Medium | The PIN-backed check is unproven, and the helper patch lacks the `device` option. | Moved to Phase 2 with cases P7 and P8, treated as a reviewed-surface expansion. |
| 15 | Medium | A simpler Phase 1: try each handle. | Adopted as Phase 1. The evidence shows a wrong handle fails after the touch, so it costs one touch, mitigated by trying the launcher guess first. **Partly unresolved:** `-4` does not separate `NO_CREDENTIALS` from other general errors, and whether the touch-first order is CTAP-mandated is unverified. P5 records it. Open question 2. |
| 16 | Low | The one-key card was contradictory. | The Phase 1 v4 card is generic, v1/v2 cards are unchanged, and the label-less context wire is defined. |
| 17 | Low | Missing card states. | Added to the Phase 2 state table. |
| 18 | Low | Missing tests. | Added downgrade, replay, fuzz, strict-parse, mismatch, context-socket and cancellation tests. |
| 19 | Low | Docs to update. | Added "Docs to update". |
