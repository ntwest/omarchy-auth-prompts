---
kind: spec
status: draft
owner: ntw
created: 2026-11-14
last_verified: 2026-11-14
---

# Choose the security key at signing time, and probe silently only for SSH login

Stop identifying the plugged-in key before a root request. The target's challenge names every enrolled key the route allows. The seat finds out which of those credentials the plugged-in key holds while it signs: by then it has the PIN, so a PIN-backed silent check can see even protected credentials. The target accepts a receipt from any allowed key of that route, and the signed outcome names the key that was used.

A silent probe without a PIN remains for one job only: choosing which SSH login identity to offer, in `security-key-present`, the replacement for `yk-has-cred`. The YubiKey serial is dropped everywhere. The owner made these decisions on November 14, revising the first draft of this spec.

Nothing here weakens root approval. Only keys enrolled for the route can approve, every approval still needs PIN or user verification plus a touch, and the outcome records which key signed.

## Owner decisions

| # | Decision |
| --- | --- |
| 1 | A touch-only credential is optional for each key. What a key carries depends on its capabilities: FIDO2 with PIN or built-in verification, FIDO2 touch-only, or U2F-only. |
| 2 | Root approval moves key choice to signing time, as described below. The serial is dropped. The silent probe stays only for SSH login identity choice. |
| 3 | The names are `security-key-present` and `~/.ssh/security-keys`. |
| 4 | With two or more enrolled keys plugged in, one touch chooses the key, then the PIN goes to that key, then a second touch signs. The PIN never goes to more than one key. A configured preference order is offered instead of the extra touch. With one key plugged in, nothing changes: PIN, then one touch. |
| 5 | Physical tests use the owner's U2F-only key now. A new USB-A key of unknown model is coming. |
| 6 | U2F-only keys are in scope for touch-only SSH login with `ecdsa-sk` only, probed with the U2F check-only authenticate. They are never used for root approval. |
| 7 | Signature counter increments from silent checks are accepted. Results are cached per plug-in so each probe runs once. |
| 8 | Touch-to-choose applies only when two or more enrolled keys are plugged in. The approval card says what to do at each step. With one key plugged in, the card is unchanged. |

## The current code assumes YubiKeys and picks one key early

### Vendor assumptions

Today a key is identified by its AAGUID (model) and an optional YubiKey serial read with a Yubico-only command. Two keys of the same model from another vendor cannot be told apart.

| Place | Assumption | Evidence |
| --- | --- | --- |
| `lib/yk_serial.py` | Yubico `READ_CONFIG` vendor command (CTAPHID `0xC2`), sent only after a sysfs check for USB vendor `1050` | `lib/yk_serial.py:20-22`, `30-42`, `183-209` |
| `lib/yk_has_cred.py` | `Match exec` helper picks a key file by AAGUID and optional serial from `~/.ssh/yubikey-aaguids` | `lib/yk_has_cred.py:1-9`, `25-26`, `50-68`, `100-107` |
| `lib/plugged_key.py` | Chooses approval label 0406 or 0407 before the request, from the same map, in a two-second turn | `lib/plugged_key.py:1-11`, `30`, `43-65`, `78-87` |
| `lib/keys.py` | Plug record stores `aaguid`, `serial_checked`, `serial` | `lib/keys.py:47-49`, `206-223`, `249-260` |
| `lib/privilege_ssh_client.py` | Fixed labels `0406`/`0407`, default `0407`. Calls `plugged_label` to pick the route's key. | `lib/privilege_ssh_client.py:807-808`, `811-841` |
| `lib/privilege_install.py` | Manifest names `yk_has_cred.py` and `yk_serial.py` | `lib/privilege_install.py:108-109` |
| `ssh/install_touch_ssh.py`, `ssh/touch-only/*` | Snapshot file `yubikey-aaguids`, Yubico comments, `Match exec` lines calling `yk-has-cred` | `ssh/install_touch_ssh.py:28-30`, `168`; `ssh/touch-only/omarchy-main/yubikey-aaguids:1-12`; `ssh/touch-only/omarchy-main/config:68-107`; `ssh/touch-only/omarchy-legion-laptop/config:25-46` |
| `README.md` | Add a key with `ykman list --serials` | `README.md:113-131` |
| `privilege/native/seat_hardware_signer.cpp` | The signer accepts only labels `0406` and `0407` | `privilege/native/seat_hardware_signer.cpp:408-424` |
| `privilege/native/seat_context_socket.cpp` | The seat context accepts only labels `0406` and `0407` | `privilege/native/seat_context_socket.cpp:320-321` |
| `lib/key_recovery.py` | USB reset limited to Yubico `1050:0406` on one tested hub port. This is deliberate and stays. | `lib/key_recovery.py:33-43` |
| `install-yubikey-auth.sh`, `ssh-askpass/yk-ssh` | Names and user text say YubiKey; the logic is generic | `install-yubikey-auth.sh:3-6`, `66`; `ssh-askpass/yk-ssh:2-6` |

The owner's two current keys have different AAGUIDs, `ff4dac45…` for 0406 and `d7781e5d…` for 0407 (`ssh/touch-only/omarchy-main/yubikey-aaguids:5-6`). A second key of either model would defeat the AAGUID check.

### Root approval binds one key per job

Every signed challenge carries exactly one `selected_key`. Version 1 has it at `privilege/native/types.hpp:188` and `privilege/protocol-v1.json:38`. Version 2, the onward challenge, has it at `privilege/native/types.hpp:237` and `privilege/protocol-v2.json:92`. The approval record repeats it (`types.hpp:200`, `211`, `250`).

The route policy already holds a key set, `RouteEnrollment::allowed_keys` (`privilege/native/broker.hpp:97-106`), but each job is held to one key from it.

A native fix is in progress in this worktree. It is uncommitted, owned by another agent, and its line numbers are as of 2026-11-14. That fix passes the key of the current route lease into each job, so the job's key can be any allowed key rather than the route default:

- `Launcher::prepare_job` and `prepare_onward_job` take a `selected_key` and write it into the challenge (`privilege/native/launcher.cpp:1519-1532`, `1604`, `1643-1656`, `1744`).
- The launcher's commit check holds the receipt to that key (`launcher.cpp:1935-1949`).
- `Broker::interactive_scope_selected_key_internal` returns the lease's key (`privilege/native/broker.cpp:4252-4277`).
- `serve_inbox_registration` puts the lease key in the registration challenge (`privilege/native/broker_server.cpp:1846-1900`). `held_inbox_frontend_is_current` drops the registration if the lease key changes (`broker_server.cpp:1937-1947`). Relay discovery and claim checks require that key (`broker_server.cpp:2497-2528`, `2578`).
- `approve_target` checks that the challenge's key is in `allowed_keys` and verifies the receipt against it (`broker_server.cpp:3092-3140`).
- `SeatInboxSupervisor` keys its controller on route plus key, and closes a controller opened for another key (`privilege/native/seat_inbox_supervisor.cpp:30-40`, `121-140`).
- `bind_seat_inbox_target_generations` accepts one mapping for each allowed key, all with one generation (`privilege/native/seat_service_configuration.cpp:527-571`).

The key is still chosen before the request. On the source, `plugged_key` guesses it. The seat signer then loads the handle named by that label (`seat_hardware_signer.cpp:408-436`). If a different enrolled key is plugged in, approval fails after the PIN.

## Root approval: the seat chooses the key while signing

### Protocol change

Add two challenge versions, so that no existing record changes meaning.

- **Challenge v3 (direct) and challenge v4 (onward).** Each copies v1 or v2 field for field, except that `selected_key` becomes `allowed_keys`. That field is a non-empty, sorted, duplicate-free list of fingerprints, at most 8 entries. Each version gets a new purpose byte and domain string, following the existing scheme in `privilege/crypto/approval-helper.c:410`. The list must equal the route's `allowed_keys` in the target's current policy at issue time. The challenge digest covers the list.
- **Approval record v3 (PAP\x03).** It names `used_key`, one fingerprint, and the challenge digest of a v3 or v4 challenge. The hardware key signs this record, so the seat cannot claim one key and sign with another.
- **Unchanged.** Route IDs, nonces, deadlines, invocation binding, the origin proof, and the v1/v2 verifier. A v3 receipt cannot pass a v1/v2 check, because the magic and purpose differ. The existing records already fail closed this way across versions (`types.hpp:242-244`).

### Seat signing

The seat signer receives the allowed list. It keeps only fingerprints it has a root-owned handle for under `/etc/omarchy-privilege/handles/`, checked with the existing binding check (`seat_hardware_signer.cpp:430-434`). Labels are looked up, not hard-coded, which removes the `0406`/`0407` limit at `seat_hardware_signer.cpp:417-424` and `seat_context_socket.cpp:320-321`.

It then counts the candidate devices. A candidate is a FIDO device that could hold an enrolled approval credential. Each candidate must meet three conditions:

- It is FIDO2 with PIN or built-in verification, never U2F-only or touch-only.
- Its AAGUID is one that root recorded for an enrolled key of this route at enrollment.
- The cached touch-only probe has not shown that it holds none of the route's keys.

Touch-to-choose applies only when two or more candidates remain.

There is one limit. Two keys of the same model can both count as candidates even if only one is enrolled, unless a touch-only probe tells them apart. In that case the card's "no enrolled credential" state below handles a wrong touch.

- **One candidate device.** This is today's flow: PIN card, then one touch. Before the touch, the helper runs a PIN-backed silent check on that device. That is a `getAssertion` with `up=false`, `pinUvAuthParam`, RP ID `ssh:ntw`, and every candidate's credential ID in the allow list. The key reports which credential it holds; credProtect level 3 does not hide it, because the request carries user verification. The helper then signs with that credential. A wrong PIN fails the check, costs one retry as today, and is not sent again.
- **Two or more candidate devices.** The seat sends CTAP 2.1 `authenticatorSelection` (`0x0B`, no PIN) to every candidate and takes the first key touched. It cancels the others with `CTAPHID_CANCEL`. The PIN card then names the chosen key. The PIN-backed check and the signature go to that key only, so the owner touches twice in total. The PIN is never sent to a second key, because a different PIN there would cost that key a retry.
- **Preference order instead of the choosing touch.** Configure an order such as `0407, 0406`. If the silent touch-only probe from the probe section can say which device carries which label, the seat sends the PIN only to the first present key in that order and skips the choosing touch. If any candidate cannot be identified without a PIN, it falls back to the choosing touch. The probe handles the seat uses for this must be root-owned copies. A hint from user-writable state could send the PIN to the wrong key and cost it a retry.

### The approval card says what to do at each step

The root approval card changes only when two or more candidate keys are plugged in. With one key, or when the preference order picks the key, the card stays as it is today:

- title `root@<target>`
- PIN field labelled "PIN for key 0406"
- the tries line under it
- then "Touch key 0406"

These strings come from `ssh-askpass/plugin/PrivilegeModel.js:179-197` and the tries wording from `polkit-dialog/PolkitModel.js:646-652`.

The card is the shared `AuthCard.qml` (`docs/architecture/authentication-ui.md`). The root adapter is `ssh-askpass/privilege-plugin/shell.qml`. The local Polkit card is not affected: `pam_u2f` keeps its own "Touch the blinking key" line (`polkit-dialog/PolkitModel.js:106-112`).

The steps for two or more candidate keys:

| Step | Card status line | PIN field | Tries line | Keys |
| --- | --- | --- | --- | --- |
| 1. Choose | "Two security keys are plugged in — touch the one you want to use". With three or more: "3 security keys are plugged in — touch the one you want to use". | Hidden | Hidden | All candidates blink |
| 2. PIN | "Key 0406 chosen" | Shown, labelled "PIN for key 0406" | That key's line, for example "5 PIN tries left" | Stop blinking |
| 3. Approve | "Touch key 0406 again to approve" | Hidden | Hidden | Only 0406 blinks |

- **Wrong PIN in step 2.** The card shows the existing "Incorrect PIN. Try again." with the chosen key's tries line. It never moves to another key.
- **A touched key holds no enrolled credential.** The card returns to step 1 with "This key is not enrolled for this command. Touch another key." The touched key is left out of the next round. If the seat finds out before the PIN, from the AAGUID or a probe, no PIN was sent. If it finds out only from the PIN-backed check, the PIN went to that key once; a wrong PIN there costs that key one try, as on any key. If only one candidate remains, the card goes straight to step 2 for that key.
- **No key is touched before the choosing timeout.** The status reads "No key was touched. Press Enter to try again, or Escape to cancel." Nothing reached any key except the selection request. The request stays open until its approval deadline. After the deadline the card shows the existing "Approval expired. This request can no longer be approved." The choosing timeout is 30 seconds, never past the deadline. **To be tested:** each model's own `authenticatorSelection` timeout.
- **Cancel (Escape).** In steps 1 and 2, the seat sends `CTAPHID_CANCEL` to every blinking key, sends no PIN, and the card shows the existing "Request cancelled" with Close. In step 3, cancellation works as it does today through signing. A key that keeps blinking until its own timeout gets the existing "Security key still waiting" notice (`polkit-dialog/PolkitAgent.qml:829`).
- **The chosen key is unplugged before step 3.** The status reads "Key 0406 was removed. Touch the key you want to use." The card returns to step 1, or to the one-key flow if only one candidate remains.

The card needs a few changes:

- A new `choose` phase in `PrivilegeModel.js`.
- `keyLabel` may be empty during `choose`. An update may set it once, and only to a label from the challenge's `allowed_keys`. Today validation accepts only `0406`/`0407` (`ssh-askpass/plugin/PrivilegeModel.js:85`).
- The summary's "· Key 0406" (`PrivilegeModel.js:121-124`) reads "· Key not chosen yet" until step 2.
- The popup records carry the label as optional until chosen (`privilege/native/popup_admission.hpp:73`, `privilege/native/seat_popup_service.hpp:169-170`, `lib/privilege_popup.py:108`).
- The tries line appears for the chosen key even though two keys are plugged in. Today `pinTriesNote` hides it whenever the key count is not 1 (`polkit-dialog/PolkitModel.js:646-652`). The root card reads the chosen device's tries without a PIN.

**Open point.** With one key plugged in, the card today names the key before the PIN, because the challenge names it. Under v3, the seat can still name it before the PIN if the AAGUID or a touch-only probe identifies it among the route's keys. If neither can, keeping the card unchanged is impossible: the label is known only after the PIN-backed check. The fallback is the SSH card's existing "Security key PIN" label, followed by "Touch key 0406" once the check names the key. See open question 7.

### The signing helper owns the device session

The helper must choose the device, check the credential and sign in one session, on one device.

OpenSSH cannot be told which device to use from this path. `sshsk_sign` passes no options to the provider (`ssh-sk.c:641-691`; `opts` stays `NULL` at line 650). With several devices, `sk_sign` for a `verify-required` key therefore picks a device by touch (`sk-usbhid.c:1163-1166`), which would cost a third touch and might pick another key. `sk_sign` already honors a `device` option (`sk-usbhid.c:1163-1164`).

Add a role to the reviewed helper, `privilege/crypto/approval-helper.c`. It runs the selection and the PIN-backed check through libfido2, then calls the provider's sign with a `device` option through a small change to `approval-helper.patch`. The verify role's existing rule still applies: the signature must have both the presence and the verification flag (`approval-helper.c:465`).

Python cannot do this step. The PIN protocol needs ECDH P-256, which the standard library lacks.

One alternative was set aside: a single signing `getAssertion` with the full allow list, letting the key choose. It saves the check, but it needs custom SSH signature assembly outside OpenSSH's reviewed code.

### Target, broker and launcher checks

- **`approve_target`.** The receipt is accepted when four conditions hold: `used_key` is in the challenge's `allowed_keys`; `used_key` is still in the route's current `allowed_keys`; the signature verifies against `public_key_for_selected(used_key)`; and presence and verification are both set. The `job_route.selected_key` substitution at `broker_server.cpp:3124-3136` becomes a membership check.
- **Launcher commit.** The equality `receipt.key_ == expected_key` (`launcher.cpp:1949`) becomes membership in the job challenge's list, with the result recording `used_key`.
- **Signed target outcome.** It names `used_key`. **Unverified:** whether the current signed execution result already carries the key; add it if not.

### Inbox registration and seat inbox mappings

Under v3/v4, the lease no longer chooses a key.

- `InboxRegistrationChallenge`, relay discovery and the controller claim carry the digest of the route's `allowed_keys` instead of `selected_key` (`broker_server.cpp:1881-1887`, `2523-2532`, `2578`).
- `held_inbox_frontend_is_current` stops comparing lease keys. It checks the route, the scope and the digest under the current policy.
- `SeatInboxSupervisor` keeps one controller per route, keyed by route and key-set digest. Reopening a route never closes a controller because a different key was plugged in.
- `bind_seat_inbox_target_generations` keeps the in-progress rule that every allowed key's mapping carries the same generation and pins (`seat_service_configuration.cpp:530-566`). The mapping becomes one entry per route with its key-set digest. Per-key entries stay readable for v1/v2.
- **To confirm with the borrowed-transport work** (`docs/specs/2026-11-13-unified-ssh-touch-design.md`): the master verifier's `open_existing(route, selected_key)` (`seat_inbox_supervisor.cpp:141-142`) binds the SSH transport to a key. Under v3 the transport needs no tie to the approval key.

### Machines at different root versions

The target issues v3/v4 only when the root policy for the route says the seat supports them. That flag is a new route enrollment field, `seat_key_choice: true`, raised by a policy generation bump after the seat is upgraded. The seat's own records are not trusted for this.

| Target | Seat | Behavior |
| --- | --- | --- |
| old | old | v1/v2, lease key, as today |
| old | new | v1/v2. The new seat signs only the named key. A different plugged key fails as today. |
| new, flag off | any | v1/v2 with the in-progress lease-key fix |
| new, flag on | new | v3/v4, key chosen at signing |
| new, flag on | old | Cannot happen. The flag is raised only after the seat upgrade is enrolled. A stale old seat refuses the unknown purpose byte and no command runs. |

Rollout: upgrade seats, then targets, then raise the flag one route at a time. Rollback: lower the flag. v1/v2 code stays until every route has run v3/v4 through the physical tests.

### Why this does not weaken approval

- **The set is fixed by root.** The list is the route's root-enrolled `allowed_keys`. The target writes it into a challenge the requester cannot alter. The seat cannot add keys, because the receipt is checked against the target's own policy. Since the in-progress lease-key fix, any allowed key can already open a lease, so allowing any of them at signing time adds no new key.
- **Same factors.** Approval credentials stay resident, `verify-required` and credProtect level 3. The helper still requires presence and verification flags in every approval signature.
- **Same binding.** The signed record binds the challenge digest, which includes the list, plus the nonce, request ID and route. It names the key that signed, so audits and outcomes still say which key approved.
- **PIN exposure does not grow.** The PIN reaches one key per request, as today. The PIN-backed check runs on the key that will sign, and a wrong PIN costs one retry, as it does now.

### What happens to `plugged_key`

Remove it from root approval. Under v3/v4, no key is chosen before the request, so `_plugged_key_route` (`lib/privilege_ssh_client.py:811-841`) and `lib/plugged_key.py` have nothing to decide. Keep them only while a route still runs v1/v2. Delete them, and the plug-record `serial` fields, when the last route raises the flag.

Do not keep it as a hint. Under v3 a wrong hint would add nothing, and keeping it would keep the serial code alive.

## SSH login: a silent probe picks the identity to offer

`security-key-present` replaces `yk-has-cred` for `Match exec`. It answers whether the plugged-in key holds the given key file's credential, using a probe without a PIN.

### Key capabilities decide what each key carries

| Capability | How it is detected | SSH login credential | Silent probe | Root approval |
| --- | --- | --- | --- | --- |
| FIDO2 with PIN or built-in verification | `fido2-token -I` lists `FIDO_2_0` or later and `clientPin` or `uv` | Optional touch-only `ed25519-sk`, or `ecdsa-sk` | CTAP2 `getAssertion` with `up=false`, no PIN | Yes, through a resident `verify-required` credential |
| FIDO2 touch-only (no PIN support) | `FIDO_2_x` with neither `clientPin` nor `uv` | Touch-only `ed25519-sk` or `ecdsa-sk` | CTAP2 `getAssertion` with `up=false` | No |
| U2F-only | Versions list only `U2F_V2` | Touch-only `ecdsa-sk` only. U2F has no Ed25519. | U2F authenticate, check-only (`0x07`) | Never |

The gate already reads `fido2-token -I` once per turn (`lib/gate.py:250-257`, `lib/keys.py:72-81`). Add a `versions` parse beside `parse_aaguid` (`lib/keys.py:111-113`) and record the capability in the plug record.

Root enrollment must refuse U2F-only and touch-only keys. OpenSSH itself refuses `verify-required` on keys without credProtect (`sk-usbhid.c:923-929`).

### Why approval credentials cannot be probed without a PIN

- The approval credentials 0406/0407 were made with `ssh-keygen -t ed25519-sk -O resident -O verify-required -O application=ssh:ntw` (`plans/ssh-mesh-design.md:25`, `58`; `ssh/authorized_keys:4-5`).
- For `verify-required`, OpenSSH sets credProtect `FIDO_CRED_PROT_UV_REQUIRED`, which is level 3 (`sk-usbhid.c:917-940`). A probe without user verification gets `NO_CREDENTIALS` from every key. Main's `yk1`/`yk2` are the same (`plans/ssh-login-keys.md:35-40`).
- The touch credentials `ntw_touch_0406`/`0407` are non-resident and carry no `verify-required` (`README.md:101-102`; `ssh/touch-only/omarchy-main/authorized_keys:3-4`). OpenSSH requests no credProtect for them (`sk-usbhid.c:917`), so they can be probed.
- **Unverified:** the exact `ssh-keygen` command for the touch credentials, and the keys' default credProtect level. Physical case P3 settles both.

Root approval no longer needs to probe at all, because its check carries the PIN.

### OpenSSH already runs this probe

OpenSSH 10.6p1, pinned in `privilege/crypto/upstream.lock:2` and installed as Arch `10.6p1-2`, sends `getAssertion` with `up=false` from `sk_try` (`sk-usbhid.c:377-418`). It treats the U2F answer `FIDO_ERR_USER_PRESENCE_REQUIRED` as found (`sk-usbhid.c:413-416`). It runs the probe for every non-`verify-required` signature (`sk-usbhid.c:466-496`, `1164-1167`), so every current touch-only login already sends it. That is inferred from source; no live trace was taken.

Source checked: `/home/ntw/.codex/worktrees/318e/omarchy-auth-prompts/.seat-agent-build/upstream/openssh-10.6p1/`.

### Reading the credential from the key handle file

- **Format.** The private section of an `sk-*` key holds `application`, `flags`, `key_handle` and a reserved string (`PROTOCOL.u2f:71-79`). `key_handle` is the FIDO credential ID (`sk-usbhid.c:973-980`). The RP ID is `application`; the touch credentials use `ssh:ntw-touch`, decoded from `ssh/touch-only/omarchy-main/authorized_keys:3-4`.
- **Flags.** `0x01` presence, `0x04` verification required, `0x20` resident (`sk-api.h:25-28`). A file with `0x04` set is never probed.
- **Parser.** `lib/sshkey.py:71-99` already reads up to `flags`. Extend it to return `application`, `flags` and `key_handle`. Encrypted files cannot be probed (`lib/sshkey.py:84-85`). The installed touch handles appear to be unencrypted, inferred from `ssh/install_touch_ssh.py:120-135`; the live files were not read.
- **Secrecy.** The handle stays in memory only. Caches and logs store only a SHA-256 fingerprint of the public key.

### Probe implementation, in the standard library

`lib/ctaphid.py` takes the transport from `lib/yk_serial.py:75-180`: lock, `INIT`, framing. It adds keepalive (`0xBB`) skipping, which the current `exchange` lacks (`lib/yk_serial.py:158-164`).

`lib/cred_probe.py` builds the probe request for the key's capability.

- **FIDO2.** `CTAPHID_CBOR` (`0x90`), `getAssertion` (`0x02`) with `{1: rpId, 2: random 32 bytes, 3: [{"type": "public-key", "id": credId}], 5: {"up": false}}`.
  - Present: status `0x00` with the UP bit clear.
  - Absent: `0x2E`.
  - Unknown: anything else, or the UP bit set.
- **U2F-only.** `CTAPHID_MSG` (`0x83`) carrying the APDU `00 02 07 00`, with data = SHA-256(client data) ‖ SHA-256(RP ID) ‖ handle length ‖ handle. U2F handles are at most 255 bytes.
  - Present: SW `0x6985` ("conditions not satisfied", meaning a touch would be needed).
  - Absent: SW `0x6A80`.
  - Unknown: anything else.

Unknown is never a match and is not cached. `fido2-assert -G -t up=false` serves as the reference tool in physical tests only.

### The map: `~/.ssh/security-keys`

```text
# <key-label> <keyfile>
0406 ~/.ssh/id_ed25519_sk_ntw_touch_0406
0406 ~/.ssh/id_ed25519_sk_ntw_0406
0407 ~/.ssh/id_ed25519_sk_ntw_touch_0407
0407 ~/.ssh/id_ed25519_sk_ntw_0407
```

A label is one physical key, and its lines list the credentials on it. Probe-able files are found from their flags, so the map needs no marker. A touch-only credential is optional, per decision 1. A key without one can still log in with a PIN credential, as `Match` lines already allow, but `security-key-present` cannot answer for it without a PIN. For such a key, it falls back to the AAGUID when the label carries an `aaguid=` hint, and otherwise answers no.

### Where probes run, cost and cache

- **In the ssh's turn.** Probes run only inside the ssh's own active turn. The gate's `Match` runs before the identity `Match` lines (`ssh/omarchy-auth-prompts.conf.in`; `ssh/touch-only/omarchy-main/config:54-55`; `ssh/touch-only/omarchy-legion-laptop/config:2`). A probe takes the libfido2-style exclusive `flock` with a one-second limit (`lib/yk_serial.py:168-180`).
- **Early exits stay.** A short-circuiting `ssh` and a live ControlMaster open nothing (`lib/yk_has_cred.py:88-91`).
- **Cost.** One probe is one `INIT` plus one request, expected to take tens of milliseconds. **Unverified;** physical tests measure it.
- **Cache.** Results are cached for each USB device and plug-in (sysfs path plus boot-id plug identity; `lib/keys.py:123-138`, `235-269`), as a map from public key fingerprint to `true` or `false`. Each probe runs once per plug-in, per decision 7. A map edit only probes new fingerprints. A replug or reboot clears the cache.
- **Several keys.** With several keys plugged in, each device is probed in sysfs order until one answers present.
- **The serial is gone.** It is not read anywhere.

## Migration keeps existing setups working

1. **Phase 1: login side, both maps.** `security-key-present` reads `~/.ssh/security-keys`. If that file is absent, it reads `~/.ssh/yubikey-aaguids` with today's rules. `yk-has-cred` stays as an alias, so current `Match exec` lines keep working.
2. **Phase 2: login snapshots.** Add `security-keys` to the snapshots in `ssh/touch-only/omarchy-main/` and `ssh/touch-only/omarchy-legion-laptop/`. Teach `install_touch_ssh.py` both names (`ssh/install_touch_ssh.py:28-30`, `168`). Switch the `Match exec` lines.
3. **Phase 3: root protocol.** Ship v3/v4, the helper role and the target checks to every machine. Raise `seat_key_choice` route by route after its physical case passes.
4. **Phase 4: removal.** Remove `yk_serial.py`, `plugged_key.py`, `_plugged_key_route`, the old map reader, the `yk-has-cred` alias and the plug-record `serial` fields. Update `lib/privilege_install.py:108-109`, `README.md:113-131` and the security-keys skill. Keep v1/v2 verification for one further release for rollback.

## Safety rules

- **Turns only.** No probe or check runs outside an active turn, or while the ready rule reports another prompt, a lock holder or an unlisted polkit helper (`lib/turns.py:307-352`). None runs while a `pkexec` is pending (`skills/security-keys/SKILL.md:19-53`). Seat signing already runs inside its own authentication turn (`lib/privilege_root_seat_session.py:43`).
- **Lock or give up.** Take the lock before the first frame. A lock that is not obtained gives unknown and no retry.
- **One PIN target.** The PIN goes to at most one key per request. It is never sent to a key chosen only by a user-writable hint.
- **Tests never open real devices.** The existing guard stays (`lib/keys.py:55-61`).
- **No secrets in logs.** No handle, credential ID, client data or PIN material appears in logs, events or caches.
- **Quirks to test.** Must test: no blink during `up=false`; how each model answers `authenticatorSelection`, which CTAP 2.0 keys lack (libfido2's touch fallback must then be checked); the U2F-only key's check-only answer; and keys with built-in verification, where OpenSSH skips the probe (`sk-usbhid.c:476-481`). A key that blinks or waits is marked as not probe-able.

## Test plan

### Automated tests, with no real device

- **`sshkey`.** Synthetic `ed25519-sk` and `ecdsa-sk` files: application, flags and handle are returned; flag `0x04` and encrypted files are not probe-able.
- **CTAP2 probe.** Golden request bytes. Replies: `0x00` with UP clear is present; `0x2E` is absent; `0x2B`, `0x36`, `0x27`, UP set, truncated replies, CTAPHID error, and a keepalive followed by success give the stated results.
- **U2F probe.** Golden APDU bytes for `00 02 07 00`. SW `6985` is present, `6A80` is absent, anything else is unknown. A handle over 255 bytes is refused.
- **Fake authenticators in `FakeSystem`.** Extend `tests/conftest.py:77-137` so each `hidraw` node has an injectable `exchange` holding `(rpId, credId)` pairs and a capability (FIDO2-PIN, FIDO2 touch-only, U2F-only), as `tests/test_yk_serial.py` already injects `exchange`.
- **Login.** Two same-AAGUID devices with different credentials: `security-key-present` offers only the matching file. A U2F device with an `ecdsa-sk` handle matches. A U2F device is never matched to an `ed25519-sk` file.
- **Turns and cache.** A busy queue or lock holder means no probe. Each probe runs once per plug-in. A replug probes again. Unknown is not cached.
- **Migration.** With the old map only, the current `tests/test_yk_has_cred.py` cases still pass.
- **Native protocol** (`tests/native/privilege/`, once the in-progress fix lands).
  - v3/v4 encode and decode round trips. The list must be non-empty, sorted, duplicate-free and at most 8 entries.
  - `approve_target` accepts `used_key` in the list and in policy. It refuses a key outside the list, a key removed from policy since issue, a v3 receipt against a v1 challenge, and a missing UV or UP flag.
  - The launcher commit uses membership. The supervisor keeps one controller per route digest.
  - Version gating: no v3 without `seat_key_choice`, and an old seat refuses an unknown purpose byte.
- **Seat selection with fake devices.** One device: the PIN-backed check and signature go to it. Two devices: selection is sent to both, the PIN goes only to the touched one, and the others are cancelled. Preference order: the PIN goes to the first identified key and the choosing touch is skipped; one unidentified candidate forces the choosing touch. A wrong PIN causes one check and no retry.
- **Card model** (`ssh-askpass/plugin/test-privilege-model.js`, `tests/fixtures/auth-card/tst_auth_card.qml`).
  - The `choose` phase shows the step 1 text, with "Two" or a count, and no PIN field.
  - `keyLabel` can be set once from empty, and only to a label in `allowed_keys`.
  - Step 2 shows "PIN for key 0406" and that key's tries line with two keys plugged in.
  - Step 3 shows "Touch key 0406 again to approve".
  - The not-enrolled, timeout, cancel and unplug texts appear as written.
  - The one-key payload renders exactly as before.
- **No leaks.** Grep the state file, events and stderr for the handle and credential bytes themselves (`skills/security-keys/SKILL.md:235-241`).

### Physical tests, run by the owner one step at a time

Run each step with no `pkexec` pending and `auth-turn list` empty. Say before each step that the key will be read.

| # | Case | Keys | Expect |
| --- | --- | --- | --- |
| P1 | Own touch credential, CTAP2 probe | 0407 (YubiKey 5 NFC), 0406 (5C Nano) | Present, no blink, no touch; time recorded |
| P2 | Other key's touch credential | each with the other's file | Absent (`0x2E`) |
| P3 | Approval credential without PIN | each with its own `ntw_04xx` | Absent, which confirms credProtect level 3. Also confirm the touch credentials are visible, which shows their level is below 3. |
| P4 | Reference tool | P1 to P3 through `fido2-assert -G -t up=false` | Same verdicts |
| P5 | Seat, one key, v3 | 0406 alone, then 0407 alone, route allowing both | PIN, one touch; the outcome names the key used |
| P6 | Seat, two keys, choosing touch | 0406 and 0407 plugged | Card shows the three steps as written. Selection blinks both; touch one; PIN to it only; second touch signs. The other key's PIN tries are unchanged. |
| P6b | Card edge cases | 0406 plus a FIDO2 key not enrolled for the route, if it counts as a candidate; then both enrolled keys | Not-enrolled text and return to step 1. Choosing timeout text, then Enter retries. Escape in steps 1, 2 and 3. Unplugging the chosen key before step 3. |
| P7 | Seat, preference order | both plugged, order `0407, 0406` | No choosing touch; PIN goes to 0407 |
| P8 | Wrong PIN | 0407 alone | One retry spent, no second attempt, clear refusal |
| P9 | Mixed versions | old target with new seat, and the reverse | Behaves as in the version table |
| P10 | End to end | fresh `ssh` main ↔ Legion after `ssh -O exit`, then `pkexec-queued /usr/bin/true` | Right identity offered; approval works with either key |

### Physical tests for the U2F-only key

The owner's U2F-only key is available now. Use a throwaway application and a scratch directory. It never goes near root approval.

| # | Step | Expect |
| --- | --- | --- |
| U1 | Read it with `fido2-token -I` | Versions list only `U2F_V2`; capability recorded as U2F-only |
| U2 | Enroll `ssh-keygen -t ecdsa-sk -O application=ssh:u2f-test` into a scratch file | Succeeds after one touch |
| U3 | Enroll `-t ed25519-sk` | Refused by the key or OpenSSH. Record the error text. |
| U4 | Check-only probe with its own handle | SW `6985`, no blink, no touch |
| U5 | Check-only probe with a 0406 touch handle | SW `6A80` |
| U6 | `security-key-present` with a test `Match` line | Offers the U2F file only when that key is plugged in |
| U7 | U2F key and 0407 plugged together, login with each file | Each file matches its own device |
| U8 | Try to enroll it for root approval | Refused, with a clear message |

### Physical tests for the new USB-A key

Model unknown; see the open questions. On arrival, run P1 to P8 with the new key in place of 0406. If it is the same model as an existing key, also run the same-AAGUID login case: two keys of one model, each with its own touch credential.

## Follow-ups found while writing this spec

These are separate fixes. Each can land on its own.

1. **`install.py:836` skips every current map line.** `compare_yk_has_cred` keeps only two-column lines (`len(w) == 2`). Every current line carries a serial, so the comparison silently checks nothing. Fix it for phase 1 and teach it the new map (`install.py:819-848`).
2. **The skill contradicts the code.** `skills/security-keys/SKILL.md:55-57` says "Do not try to read which key is plugged in", but `plugged_key` and `yk-has-cred` do exactly that inside a turn. Rewrite the passage to say when reading is allowed: in a turn, locked, and cached per plug-in.
3. **The PIN advice names a Yubico tool.** `polkit-dialog/PolkitModel.js:707` tells the user to run `ykman fido access change-pin`. Use vendor-neutral advice such as `fido2-token -S`, or name both.

## Open questions for the owner

1. What is the model of the new USB-A key? Is it the same model as an existing key? That decides whether the same-model case can be tested.
2. Should the preference order live in root policy, so it is the same on every seat, or in a seat-local file?
3. To allow preference order without a choosing touch, root needs copies of each key's touch-only handle under `/etc/omarchy-privilege/`. Is that acceptable?
4. What should happen when no candidate device answers `authenticatorSelection` (CTAP 2.0 keys)? Use libfido2's touch fallback, or require the preference order?
5. Is a cap of 8 allowed keys per route right?
6. When should v1/v2 be removed: after one release of v3/v4 on every route, or later?
7. With one key plugged in that neither the AAGUID nor a touch-only probe can identify, the card cannot name the key before the PIN. Is the fallback acceptable: "Security key PIN", then "Touch key 0406"? Or should every approval key carry a touch-only credential or a unique AAGUID, so the card always stays unchanged?
8. Is "This key is not enrolled for this command. Touch another key." the right wording? And is a 30-second choosing timeout with "Press Enter to try again" right, or should a timeout cancel the request?

## Adversarial Review

Pending: not yet reviewed.
