---
kind: spec
status: retired
owner: ntw
created: 2026-11-18
last_verified: 2026-11-18
---

# Target chooses PIN plus touch, or touch only, for remote root approval

> **Retired 2026-12-01.** This describes the privilege broker, seat signer or patched OpenSSH, whose source was removed in commit 9955e36. Links into `lib/`, `bin/`, `privilege/` and `ssh/seat-agent/` point at files that no longer exist; read them at commit 5b8b864. Current state: [the retirement plan](../../../plans/2026-11-29-legacy-privilege-retirement.md).

Remote root approval follows a setting on the machine that runs the command. The owner chooses PIN plus touch, or touch only. A machine with no setting stays on PIN plus touch.

The owner asked for that choice on 2026-11-18. Ordinary SSH and local pkexec are already touch-only on the machines that were live. Remote root approval has no such choice today. The approval signer always asks for a touch and a PIN, and the verifier accepts the signature only when both flags are present.

## Agent Index

- Read when: changing whether remote root approval requires a PIN, the approval signer flags, or the approval verifier flags.
- Evidence: [approval helper](../../privilege/crypto/approval-helper.c), [offline verifier](../../privilege/native/offline_verifier.cpp), [seat hardware signer](../../privilege/native/seat_hardware_signer.cpp), [shell setting readers](../../../../lib/system_checks.py), and [crypto flag tests](../../tests/test_privilege_crypto.py).
- Remaining work: the owner accepted this design. Tasks 1–4 are implemented on `plan/approval-verification`. Nothing is installed or enrolled. Do not retire this spec. Live enrollment and a per-machine setting change still wait for a separate ask.
- Boundary: the proof is source and tests with generated keys. Live enrollment, install, and a per-machine setting change wait for a separate ask.

## What the owner decided

The machine that runs the command decides. Its setting is the rule the verifier enforces.

Touch mode uses a new approval credential on each YubiKey. The credential is resident and touch-only. Its application stays `ssh:ntw`. The owner picked this over reusing the login touch keys.

A PIN signature still counts when that machine asked for touch. A touch signature against a machine set to PIN fails.

The first delivery is a proof in source and tests. It uses generated keys. It does not enroll a physical key, install a release, or edit the live setting.

## Why the current approval key cannot sign with touch only

Each current approval credential was created with `verify-required`. OpenSSH then sets the authenticator so that credential will not sign until the PIN is entered. The signer flag in [approval-helper.c](../../privilege/crypto/approval-helper.c) cannot remove that requirement.

The login keys `ssh:ntw-touch` are a different application. The verifier requires `ssh:ntw`. Those login keys stay login keys.

Local `[polkit] security-key-pin` in `shell.toml` changes the pam_u2f line only. It is not this switch.

## Approaches

Three ways were considered.

1. Enroll a second resident approval credential per key, touch-only, application `ssh:ntw`. The target's own setting selects the mode. The owner chose this on 2026-11-18.
2. Accept the existing `ssh:ntw-touch` login keys when the target is set to touch. Nothing new to enroll. The owner rejected this. Those keys are the ordinary SSH touch keys, and they are not resident approval credentials.
3. Clear the PIN flag on the current `verify-required` credential and leave enrollment unchanged. This cannot work. The authenticator still refuses to sign that credential without the PIN.

## Goals

The owner can set each target to touch only, or leave it on PIN plus touch.

Unset, and every value other than the exact string `touch`, keeps today's PIN plus touch rule.

Touch mode accepts a signature from the new touch credential, and it still accepts a PIN signature from the current approval credential.

PIN mode keeps requiring both the touch and the PIN. A touch-only signature is refused.

The seat asks for a PIN only when it is signing a PIN credential. When the target asked for touch and the plugged key holds the touch credential, the seat asks for a touch and no PIN.

## Non-goals

This proof does not enroll the three physical keys. The serials in use are 0406, 0407, and 0408. Enrollment waits until the owner asks, and it is one key at a time.

This proof does not install, push, or reload sshd. The installed user release stays the current release until a separate install request.

This proof does not change local pkexec, PAM, or `[polkit] security-key-pin`.

This proof does not open root SSH login. Main continues to refuse it.

This proof does not change approval purpose numbers 4, 7, and 9, or their signature namespaces.

This proof does not use a U2F-only key for root approval.

## Anti-goals

A setting on the seat must not be able to make a PIN target accept a touch-only signature.

A missing file, a parse error, or any value other than `touch` must not select touch mode.

The login touch keys must not become approval keys.

## Constraints

The helper stays the flag check. It does not read the user's config file. The target process that already calls the helper reads the file and passes the mode. Today's call with no mode keeps requiring both flags, so an old caller stays on PIN plus touch.

The mode the seat hears is advice for the prompt and the handle choice. It stays outside the hardware-signed approval record. The target enforces the file it read, so a seat that signs touch against a PIN target fails closed. A seat that signs with a PIN against a touch target succeeds.

The native broker runs as root. It reads `/home/ntw/.config/omarchy/shell.toml` on that target. It does not use the process home directory.

No libfido2 tool runs against a physical key for this proof. Tests keep using the dummy provider the crypto tests already drive. A live enroll later follows the security-key rule: no `ykman`, `fido2-*`, `ssh`, or `ssh-keygen -K` while a `pkexec` may be waiting.

The setting is a normal user file. This proof adds no signature gate, hash pin, or extra approval around editing it.

## The setting

On the target, `[privilege]` in `/home/ntw/.config/omarchy/shell.toml` gains one key, `approval`.

The only touch value is the exact string `touch`. The string `pin`, a missing key, a missing file, malformed TOML, and any other value mean PIN plus touch.

The reader is new. It does not go through `security_key_pin_setting` in [lib/system_checks.py](../../../../lib/system_checks.py). That function remains the local polkit reader.

## What the verifier accepts

[approval-helper.c](../../privilege/crypto/approval-helper.c) checks approval purposes 4, 7, and 9 in one place. The signature has to be a security key whose application is `ssh:ntw`. Both modes require the user-presence flag. A signature with no touch is refused in both modes.

PIN mode also requires the user-verification flag. That is today's check. The helper's current five-argument verify command stays PIN mode. An explicit `--verification pin` is the same rule.

Touch mode allows the user-verification flag to be present or absent. `--verification touch` selects it. Any other verification argument fails.

[offline_verifier.cpp](../../privilege/native/offline_verifier.cpp) is the production caller that spawns `privilege-verify` with role `approval`. It passes `touch` only when the target file says `touch`. Every other read result omits the new argument or passes `pin`.

## What the seat signs

[seat_hardware_signer.cpp](../../privilege/native/seat_hardware_signer.cpp) loads one root-owned handle file per enrolled public key from `/etc/omarchy-privilege/handles/<label>`.

Each enrolled approval public key has a class, `pin` or `touch`. A key with no class is `pin`, so current enrollment keeps working.

The hardware-signed approval record does not gain a mode field. A missing mode means PIN. The sign helper learns `--verification pin` and `--verification touch`. Absent means PIN, including the current pin-fd path. Touch mode does not call `read_pin` and does not send a PIN to the provider.

In PIN mode the seat offers only class `pin`, reads one PIN, and sets both flags. That matches today's signer, which sets user presence and user verification together.

In touch mode the target sends a v4 challenge whose allowed-key list contains both classes, while `seat_key_choice` stays off. The seat tries class `touch` with user presence only and no PIN read. If the plugged key holds none of those credentials, the seat falls back to class `pin`, asks for the PIN, and sets both flags. The touch-mode verifier accepts either signature. A PIN target accepts only a PIN signature.

An old seat keeps receiving today's one-key challenge. A PIN signature still satisfies a target whose file says `touch`.

## The new credential

Later enrollment, not this proof, creates one resident credential per key:

- `~/.ssh/id_ed25519_sk_ntw_approval_touch_0406`
- `~/.ssh/id_ed25519_sk_ntw_approval_touch_0407`
- `~/.ssh/id_ed25519_sk_ntw_approval_touch_0408`

The application is `ssh:ntw`. The credential requires a touch. It is created without `verify-required`. The comment is `ntw-approval-touch@yk-` plus the serial. These files are not SSH login identities and are not written into `authorized_keys`.

The existing PIN files `id_ed25519_sk_ntw_0406`, `_0407`, and `_0408` stay the class `pin` credentials. The login files `id_ed25519_sk_ntw_touch_0406`, `_0407`, and `_0408` stay on application `ssh:ntw-touch`.

## What the card shows

PIN mode keeps the current PIN-and-touch card.

`sign_approval` in [root_seat_admission_controller.cpp](../../privilege/native/root_seat_admission_controller.cpp) claims the PIN before any handle try. A second card summon is ignored, and the touch phase cannot submit a PIN. A missing touch credential and a missed touch share helper stage 7, error -4.

The seat claims the PIN only after the touch try returns that helper result, and the open card moves from touch to a PIN submit. A missed touch takes the same fallback for this proof. Separating a missed touch from a missing credential is later work.

## How the proof is tested

The flag matrix in [tests/test_privilege_crypto.py](../../tests/test_privilege_crypto.py) already rejects touch without PIN, PIN without touch, and neither, and it accepts touch plus PIN. Extend that matrix for both modes and for approval purposes 4, 7, and 9.

PIN mode keeps those results. Touch mode accepts touch with no PIN, accepts touch plus PIN, and rejects a signature with no touch.

The config reader tests cover `touch`, `pin`, a missing key, a missing file, malformed TOML, and a wrong string. Only `touch` selects touch mode.

A seat test with generated keys shows three paths. Touch mode with a touch credential signs without a PIN read. Touch mode with only a PIN credential falls back to the PIN. PIN mode refuses a touch-only signature. A policy test accepts a displayed label that passes `valid_key_label` and is outside `0406`, `0407`, and `0408`, and it accepts six displayed keys. It rejects nine displayed keys, and it rejects a label that fails `valid_key_label`.

No test opens a physical key. No test installs a release.

## Rollout after the proof

The proof lands in source only. Install waits for a separate request.

After install, an unset file still means PIN plus touch. The old verifier, until it is replaced, still requires both flags even if the file says `touch`.

The intended live order is: install the new seat and the new verifier together, enroll a touch credential, then set that target to `touch`. An old verifier still requires both flags even if the file says `touch`. An old seat still receives today's one-key challenge.

## Where the key list lives

The public keys, fingerprints, labels, and class live in the root enrollment the caller supplies. [lib/privilege_enrollment_builder.py](../../lib/privilege_enrollment_builder.py) renders that document. It does not discover keys on its own.

The owner confirmed on 2026-11-18 that this list is configuration. A touch setting names both classes from that list. `seat_key_choice` stays off. The touch setting is what causes the v4 challenge, not the key-choice flag.

Today the document is not the whole check. `valid_displayed_key_label` in [broker.cpp](../../privilege/native/broker.cpp) accepts only `0406`, `0407`, and `0408`, and `displayed_keys_are_valid` rejects more than three displayed keys. The same trio is repeated for a single selected label in [seat_context_socket.cpp](../../privilege/native/seat_context_socket.cpp), and in `lib/privilege_popup.py`, `lib/privilege_popup_verifier.py`, `lib/privilege_popup_card_wire.py`, `lib/privilege_entry_transport.py`, `lib/privilege_cli.py`, `lib/privilege_ssh_client.py`, `lib/privilege_connection_cli.py`, and `lib/privilege_status_runtime.py`. The enrollment builder's `KeyLabel` type and `_REQUIRED_OWNER_KEY_LABELS` are the same trio, with `0406` and `0407` required.

A list of several labels on the v4 path already uses `valid_key_label`: letters, digits, `_`, and `-`, at most 16 bytes, at most `maximum_allowed_keys` (8) in [privilege/native/types.hpp](../../privilege/native/types.hpp).

This proof makes every approval-path check follow the enrolled list and `valid_key_label`. It removes the compiled-in trio and the cap of three. Eight remains the protocol maximum. Each route's allowed-key count stays equal to the displayed-key count, which is the current rule in `displayed_keys_are_valid`. The class is a field on the enrolled key. The label text does not imply the class. A key with no class is `pin`.

The handle file name is the enrolled label. Test fixtures may keep the example label `0406`. That sample data is not an allowlist.

Challenge frames reject trailing bytes, in [lib/privilege_protocol.py](../../lib/privilege_protocol.py) and [lib/privilege_protocol_v2.py](../../lib/privilege_protocol_v2.py). Seat admission frames do the same in [lib/privilege_seat_admission_wire.py](../../lib/privilege_seat_admission_wire.py). The mode is carried by which challenge the target sends. It is not appended to a frame an old seat already parses.

## Calls left to the builder

The native reader may parse this one key itself or call the Python reader. It reads `/home/ntw/.config/omarchy/shell.toml` on the target, and only the exact string `touch` selects touch mode.

The touch-card wording is the builder's choice. It stays consistent with the existing touch card, and it follows the card limits above.

Which test modules grow the new cases is the builder's choice, as long as the cases in "How the proof is tested" exist.
