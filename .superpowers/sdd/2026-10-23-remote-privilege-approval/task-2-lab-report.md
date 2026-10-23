<!-- docgraph: ignore -->
# Task 2 lab integration report

## RED

- The first crypto guest preparation failed because its stale signed pacman database selected
  removed package versions. A refreshed signed database then exposed that `base-devel` did not
  fit on the disposable root filesystem.
- The first crypto ISO boot refused before a build because `xorriso` put the staged repository
  and OpenSSH tree at the ISO root, while the guest expected them below `crypto/`.
- The first policy native-fixture boot reached `measure` and `capture`, then the real
  `activate` invocation returned nonzero at `guest-run.sh:369`. No policy report was accepted.

## GREEN evidence and earlier policy state

- `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_privilege_lab.py tests/test_privilege_policy_image.py`
  returned `30 passed, 5 skipped` after the guest adapter changes.
- The corrected crypto VM ran the authenticated OpenSSH source tree with SHA-256
  `47f321096c6163850d5b0827810b8cde8f98e2ab16f329503f8f18959e02f07e`. Its initial focused run
  reported `26 passed in 0.20s`; the eight named checks then followed their individual focused
  assertions. The production helper printed
  `{"version":1,"proof_provider":false,"offline_verify":true}`. The guest emitted all eight
  named markers and `crypto passed`, then powered down.
- Policy staging now installs the native fixture and fixed root-owned transition helper. It uses
  `measure`, `capture`, `activate`, and `maintenance` rather than reimplementing admission in
  the guest shell. The helper was updated for the pending 10-line authority-record contract.
- An earlier policy activation remained unproven. The native helper did run: it installed the
  Polkit snapshot drop-in and restarted Polkit. The native verifier then returned `error=denied`.
  The native owner identified a newline parsing defect in the D-Bus PID result and is supplying
  a corrected binary plus a revised authority-record contract. Future failure output retains the
  helper log, `systemctl status polkit.service`, and the last 40 Polkit journal lines.

## Final policy VM result

- The final `OMARCHY_PRIVILEGE_LAB=1 privilege/lab/run.sh policy` run passed. Its generated
  `.privilege-build/reports/policy.json` has `passed: true` and all 13 required checks true.
- The guest kernel was `7.2.9-arch1-1`. The native activation observed D-Bus owner `:1.10`,
  Polkit PID `835`, process-start identity `0x2c0`, and mount-namespace digest
  `c2ad5a97d5789b4402278194478d090d8ceb18a641b92e974a58eafb203df0be`.
- The guest exercised all eight policy source roots, including an absent root represented by an
  empty SquashFS layer. Native capture refused an escaping symlink, `_KEEP` rule, blank mapping
  argv1, and duplicate mapping. It also refused a forged manifest and a capture held across
  maintenance; a fresh capture then activated normally.
- The active authority exposed all eight roots as read-only SquashFS mounts. A host-side rule edit
  did not change its authorization result. The retained local action remained visible in the
  authority namespace. The denied action stayed denied with `auth_admin`, and maintenance waited
  for authorization to settle without waiting for the already-authorized five-second command.
- Maintenance removed the active authority record, restored stock Polkit, and accepted a newly
  added live action. The guest reset only systemd's Polkit start-rate counter before that final
  stock-service restart; it did not change the native policy boundary or service hardening.

## Failure fixes confirmed in the guest

- Cloud-init previously reused a source-hash instance ID when a temporary diagnostic edit was
  reverted. Preparation attempts now add a unique token, so a required setup run cannot be
  skipped because its old ID remains cached.
- The root-owned transition helper now advances the `profile-epoch` file during maintenance and
  returns success when no snapshot image is mounted. The native boundary verifies the epoch
  advance and refuses the held capture.

## Round 4 final policy observations

The latest policy run passed all 15 checks using two actual offline QEMU boots. It supersedes the
older 13-check claims about pending authentication and reboot safety. The final serial is
`.privilege-build/serial/policy.log`; the second boot is also retained separately at
`.privilege-build/serial/policy-after-reboot.log`. The report is
`.privilege-build/reports/policy.json` and the public parser accepted it.

The first boot captured the reviewed profile, saved the capture's boot identity, epoch, and
image/source/review fingerprints, and activated the snapshot. The second boot observed that the
snapshot mount, runtime drop-in, and authority record were absent before cleanup or any service
restart. It reconstructed the old capture only after checking that its measured profile, source,
review evidence, and epoch were unchanged. Activation rejected the previous boot identity. A new
capture then activated and verified. The fixture also rejected instances with a changed boot
identity or generation.

- Previous boot SHA-256: `37131b9f9927c0797c6b2ad70f36a6189fa388a1f3c32bec851073a15b0055a9`.
- Current boot SHA-256: `c5d841ab8d00e481f371a28056380cae0123d70d88b3a5d584902e26bf4683d5`.
- Snapshot SHA-256: `630fabea9f953b052f3c118cf568de9a6a37bd569ceed27b5e8ad2f670a3ac18`.
- Kernel fs-verity SHA-256: `c8bca503ca0d8a617be35ffa047e91b9d4b36c9e0b603b269d4607f1ed25bd65`.
- Stock authority PID 592, start identity `0x29b`, D-Bus owner `:1.8`, kernel `7.2.9-arch1-1`.
- Guest script SHA-256: `bf6ec8f5cb5f635597fb9fe04ac28dcd15adce4417c6dd28d2561c7721e5e792`.

The native software agent observed `BeginAuthentication` for
`org.omarchy.privilege-lab.sleep` from `:1.8`. The test confirmed that no command had started, wrote
an earlier live `NO` rule for that same action, and confirmed the new file was absent from the
snapshot authority's mount namespace. It then began maintenance. Maintenance persisted its disabled
state but remained blocked on the shared authentication lease; the original authority owner and
record still existed, and the command had not started. Only then did the test release the software
authentication response.

The response sender was root, the cookie-owner UID argument was 1000, and the selected identity was
root. Stock Polkit accepted the response, and stock setuid `pkexec` started the root command. That
command waited on a separate finish control. The fixture released the authentication lease;
maintenance returned while the command remained unfinished. The test then released and reaped the
command. After maintenance restored live policy, stock Polkit denied the same action under the
new `NO` rule, and it accepted the separately added live-policy action.

Serial checkpoints include `reboot_did_not_restore_snapshot_authority`,
`reboot_capture_refused=ok`, `stock_authentication_pending_observed passed`,
`maintenance blocked_on_pending_auth`, `AuthenticationAgentResponse2 accepted`,
`authentication_resolved command_still_running`, `maintenance returned_before_command_end`, and
`live_host_edit_denies_after_maintenance`. The BeginAuthentication text is copied from the fixture's
log after settlement; the earlier pending checkpoint itself required that logged message before
changing policy or starting maintenance.

Both proof boots used `-nic none`, no host mount, and no USB device. Guest preparation used only
its isolated network and signature-checked packages. No host root command, package installation,
SSH session, authentication device, PAM edit, or trust change occurred. The native fixture and
transition helper remain lab deliverables; review and controller integration remain pending.

## Latest independent crypto VM observations

Before Task 2 lab edits, the unchanged Task 4 crypto VM passed 29 tests and all eight checks at the
then-current source. After Task 4 commit `983b169`, another real VM passed 32 tests in 0.19 seconds,
all eight checks, and the production manifest checks. The production helper printed
`{"version":1,"proof_provider":false,"offline_verify":true}`. Its arbitrary-provider negative
case verified that both admission and PIN descriptor contents remained unread before emitting
`production_manifest_rejects_proof_provider passed`. No Task 4 author file was edited by this worker.
A final run with the final shared guest script is recorded below when complete.

The final shared-script crypto rerun at Task 4 source `983b169` also exited 0 with 32 tests in
0.19 seconds, all eight checks, and the same production manifest. Its guest script SHA-256 is
`bf6ec8f5cb5f635597fb9fe04ac28dcd15adce4417c6dd28d2561c7721e5e792`. The controller subsequently
identified a Task 4 application-binding correction for the existing owner keys (`ssh:ntw`). That
separate change and its new crypto VM run remain pending; these results do not claim to cover it.

## Round 5 provenance-bound policy run

The final `OMARCHY_PRIVILEGE_LAB=1 privilege/lab/run.sh policy` run exited 0 after two offline
boots. The public parser accepted `.privilege-build/reports/policy.json`: `passed: true`, with all
15 policy checks true. Each boot logged the expected source-manifest and seed-manifest SHA-256 and
the final installed-file verification marker. The host checked the input files after preparation,
after staging, before boot, and before report acceptance. It also checked the final ISO bytes.

The saved source manifest is `.privilege-build/reports/policy-inputs.sha256` with SHA-256
`45269194b76081cdaa7d13e1c3ab27eb1be905bd36354a76fc05e613a99df60f`. The saved seed
manifest is `.privilege-build/reports/policy-seed.sha256` with SHA-256
`b493f811069c26c7c1472562f77534c11e45c89d7ae0c6ce0f2c8fbced08f2aa`. The policy ISO
SHA-256 is `ec167d89a10dad9e101916e05e0782a19bccb1449938455bf8af0e775ec2e485`.
The report contains these exact three hashes. The guest script SHA-256 is
`4b21b97521c3504cd000073854bc99fcb6945f668badeaff5fef38fef835909f`.

The source and seed manifest negative tests refused helper, source, binary, and staged-copy
mutations. A four-line seed manifest with a duplicated valid file entry was also refused. A
diagnostic repeat failed after both guest boots because an earlier read-only report copy could not
be overwritten; the runner now removes old report copies before a new run. The final run passed
after that host-side repair. Its serial evidence is `.privilege-build/serial/policy.log`, with the
second boot also at `.privilege-build/serial/policy-after-reboot.log`.
