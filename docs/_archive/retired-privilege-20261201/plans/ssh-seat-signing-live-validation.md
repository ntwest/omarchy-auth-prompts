---
kind: runbook
status: retired
last_verified: 2026-11-02
---

# Validate seat signing before using it on real machines

> **Retired 2026-12-05.** This describes the privilege broker, seat signer or patched OpenSSH, whose source was removed in commit 9955e36. Links into `lib/`, `bin/`, `privilege/` and `ssh/seat-agent/` point at files that no longer exist; read them at commit 5b8b864. Seat SSH signing and remote approval now live in remote-approval: `/mnt/work/projects/remote-approval/docs/architecture/README.md`. Current state here: [the retirement plan](../../../plans/2026-11-29-legacy-privilege-retirement.md).

Reusable seat signing has implemented source and simulated evidence. Its complete physical-key and desktop matrix remains pending. The original preparation used release `33dd196` as its rollback baseline. Later [machine observations](../machines/omarchy-legion-laptop.md) and the [narrow privilege live record](../docs/_archive/handoff/2026-10-29-085836-reusable-connection-live-verified.md) are dated evidence, not a complete current fleet inventory or delegated-signing matrix. Establish the actual installed candidate and rollback baseline before any new run.

This runbook requires separate owner approval before installation, shell restart, live SSH changes or physical tests. The [approved design](ssh-seat-signing-design.md), [reuse design](ssh-seat-signing-reuse-design.md), and [implemented architecture](../docs/_archive/retired-privilege-20261201/architecture/seat-signing.md) define the requirements. Preserve every physical negative and observed-card requirement below when preparing the next candidate.

The roles are S, the owner's seat; R, the machine running the submitted command; and D, the onward destination. Only user `ntw` is supported. Do not change basement root's existing `from="100.64.0.10"` restriction or its forwarding prohibitions. Keep existing connections and the recovery path open.

## Prepare and review an inactive release

Ordinary releases need no seat bundle. A feature release requires the exact production bundle from the pinned builder. The installer checks source, archive, recipe, patch, wrapper and artifact hashes. Recipe identity uses relative source filenames, so matching source bytes work at different checkout paths. The installer rejects proof builds and incompatible installed OpenSSH. These are local metadata checks; they do not start an agent or touch a key.

Run release preparation from a clean, reviewed and tested commit. Build into a new output directory; use a unique suffix if the example path already exists. This compiles the production signer without executing it. Use the already authenticated pinned source.

```bash
ssh/seat-agent/build.sh --mode production \
  --source "$PWD/.seat-agent-build/upstream/openssh-10.6p1" \
  --output "$PWD/.seat-agent-build/reuse-production"
```

For the inactive release, give only the installer child a new private HOME under the ignored build directory. Create its `.nobackup` marker. Preserve the real installed state and compare it afterward.

```bash
candidate_home="$PWD/.seat-agent-build/reuse-review-home"
mkdir -m 700 "$candidate_home"
touch "$candidate_home/.nobackup"
HOME="$candidate_home" /usr/bin/python3 -I install.py build \
  --seat-agent-bundle "$PWD/.seat-agent-build/reuse-production"
```

`build` writes a versioned inactive release. It does not create `current`, install launchers, change SSH configuration or restart the shell. `INSTALL.json` lists feature launchers. `RELEASE.json` hashes all other regular release files, including compiled Python caches. Fresh staging rejects checkout caches and compiles source before hashing. It checks hashes before staged launcher imports and again afterward. Activation and rollback reject extra, missing or changed files, including caches created later at runtime. These checks protect activation integrity; files are not monitored continuously after activation. Inspect the manifest and record the commit, candidate path and manifest hash before approval.

`INSTALL.json` must include `ssh-seat-session`, `ssh-seat-job` and `ssh-seat-remote`. Confirm the release contains all session, wire, job, PIN and prompt runtime modules. Record every manifest entry and hash, the pinned production inputs and the helper capability. Report source completion, inactive-artifact completion and deployment separately.

After rollout approval, install the same reviewed feature source and bundle through `install.py install --seat-agent-bundle /absolute/production-bundle --no-restart` on each participating machine. Do not add `--ssh-config` for this feature. Each possible R needs the matching helper at `/home/ntw/.local/bin/ssh-seat-remote`. Its protocol is `ssh-seat-remote/2`; the full capability also hashes the relevant module and launcher bytes. No automatic remote installation or PATH fallback exists.

Installation changes plugin files. The running keepLoaded plugin still needs a separately scheduled shell restart. Before that restart, inspect `auth-turn list` and pending authentication processes. Wait until all prompts finish. Never restart with a pending pkexec. No restart is authorized by release preparation.

After the approved restart, require this read-only query to return exactly the following object:

```text
omarchy-shell ssh-askpass-seat status
{"version":3,"completeContext":true,"requestCleanup":true,"combinedApproval":true}
```

Old or missing plugins, extra/missing fields and numeric boolean substitutes must refuse admission before key use. The local bundle must also pass validate-only checks before opening a new session. A remote helper mismatch may require one outer authentication to discover; it must refuse before any onward provider call. The generated `InstallPaths.authTurn` must name the local absolute installed `auth-turn` launcher. Post-PIN Escape uses that launcher with the exact queue sequence and process start identity.

The lock query is `omarchy-shell lock status`, without `-q`. Its `locked`, `requested`, `pending`, `sessionLocked` and `secure` fields must all be actual JSON false values. Any true flag, absent/duplicate field, invalid JSON, command failure or timeout cancels. Never substitute an assumed desktop state.

## Have the owner review the exact local roster

Create no credentials. Use the existing unencrypted supported SK handle and its full matching public identity. The owner must review the full public host keys through an already trusted source. Do not use automatic trust, DNS discovery or an unauthenticated key scan.

Each seat reads `$XDG_CONFIG_HOME/omarchy-auth-prompts/ssh-seats.json`, defaulting to `/home/ntw/.config/omarchy-auth-prompts/ssh-seats.json`. The following is the exact schema, with deliberately invalid placeholders. Replace every placeholder with owner-reviewed values before use. Do not copy this example as a working roster.

```json
{
  "v": 1,
  "seat": "main",
  "key": {
    "handle": "/absolute/path/to/existing-sk-handle",
    "label": "Owner key 0407",
    "public_key": "sk-ssh-ed25519@openssh.com CANONICAL_BASE64_BLOB"
  },
  "hosts": [
    {
      "id": "main",
      "name": "Main",
      "aliases": ["omarchy-main", "OWNER_REVIEWED_MAIN_ALIAS"],
      "address": "OWNER_REVIEWED_MAIN_ADDRESS",
      "port": 22,
      "public_key": "ssh-ed25519 FULL_MAIN_BASE64_BLOB"
    },
    {
      "id": "laptop",
      "name": "Laptop",
      "aliases": ["OWNER_REVIEWED_LAPTOP_HOSTNAME"],
      "address": "OWNER_REVIEWED_LAPTOP_ADDRESS",
      "port": 22,
      "public_key": "ssh-ed25519 FULL_LAPTOP_BASE64_BLOB"
    },
    {
      "id": "basement",
      "name": "Basement",
      "aliases": ["OWNER_REVIEWED_BASEMENT_HOSTNAME"],
      "address": "OWNER_REVIEWED_BASEMENT_ADDRESS",
      "port": 22,
      "public_key": "ssh-ed25519 FULL_BASEMENT_BASE64_BLOB"
    }
  ]
}
```

Use `seat: laptop` and laptop's existing 0406 handle/public identity when seated there. The configured seat must match the local hostname through its ID, name or aliases. Exactly three distinct host pins are required. Copying main's roster unchanged to laptop fails the hostname check.

Every object rejects missing or extra fields, and duplicate JSON keys fail. Host IDs, aliases and addresses start with an ASCII letter or digit. They contain only ASCII letters, digits, underscore, dot, colon or hyphen, and are at most 253 characters. Display names and key labels must be clean and at most 120 characters. Names and aliases must resolve uniquely without case ambiguity. Ports are integers from 1 through 65535.

Public keys contain exactly a supported type and canonical base64, with no comment. Host keys support Ed25519, NIST P-256 ECDSA and RSA. SK identities support Ed25519-SK and ECDSA-SK with an `ssh:` application. Host fingerprints must be distinct. The roster is at most 65536 bytes and contains no NULs. Encrypted, software, unsupported or mismatched handles fail before loading; the admitted handle becomes a private immutable snapshot.

## Record labels and isolate every physical test

Before every operation that can use a key, announce the seat, key, requester, destination and expected PIN/touch sequence. Inspect the authentication queue and pending pkexec processes immediately beforehand. If any pkexec may be waiting, stop and let it finish. Do not run key-discovery tools to identify the plugged-in key.

Use private, explicit SSH profiles with pinned known-hosts files, the selected existing handle and user `ntw`. Direct baseline profiles use `IdentitiesOnly yes`, no inherited config, no proxy and `ControlMaster no`/`ControlPath none`. The reusable feature owns its separate finite master, profiles and process groups. Do not close, reuse or change an ordinary SSH or herdr master to establish acceptance.

For each PIN-and-approval, touch, retry and queue phase, record the labels the owner actually saw. Count the cold session-opening authentication separately from warm onward authentication. Every feature phase must name requester, `ntw` destination, key, seat, job, expiry and submitted description. Treat missing, “unknown”, inherited or incorrect labels as a failure and stop before approval. Never record a PIN or credential-handle bytes. Do not intentionally enter a wrong PIN.

Use one row per observed phase; do not fill expected values into the observed column. Mark a phase that never appeared `not observed`, with its reason.

| Test and job | Connection/phase | Expected requester and destination | Observed full labels | Result/time |
|---|---|---|---|---|
| Pending | Pending | Pending | Not observed | Pending |

## Run direct laptop logins before delegated jobs

Both direct laptop logins are untested. At laptop with 0406, announce and run a fresh private-profile login to main, then a separate fresh login to basement. Use the installed askpass and the ordinary queue flow. Each must show the correct destination, key, requester and PIN/touch behavior. Record results independently; success at one host proves nothing about the other.

The commands below are future supervised rollout instructions. Do not run them during release preparation. After installation and roster review are approved, create a private profile on laptop from its reviewed roster. The owner must confirm that roster's existing handle is 0406. This preparation reads and validates the local handle; it opens no key device and creates no credential.

```bash
baseline_dir=$(mktemp -d "${XDG_RUNTIME_DIR:?}/ssh-seat-baseline.XXXXXXXX")
chmod 700 "$baseline_dir"
touch "$baseline_dir/.nobackup"
/usr/bin/python3 -I - "$baseline_dir" <<'PY'
import os
import sys
from pathlib import Path

home = Path.home()
share = home / ".local/share/omarchy-auth-prompts"
release = share / "releases" / (share / "current").read_text().strip()
sys.path[:0] = [str(release / "lib"), str(release / "polkit-dialog")]
from seat_policy import load_roster
from seat_profiles import config_path

roster = load_roster()
roster.validate_local_seat()
if roster.seat != roster.resolve("laptop"):
    raise ValueError("run this baseline at the reviewed laptop seat")
roster.key.validate_handle()
if any(char in str(roster.key.handle) for char in "\r\n"):
    raise ValueError("handle path cannot contain a config newline")
gate_path = home / ".ssh/omarchy-auth-prompts.conf"
gate = gate_path.read_text()
expected = (release / "ssh/omarchy-auth-prompts.conf.in").read_text().replace("@BIN@", str(home / ".local/bin"))
if gate != expected or not os.access(home / ".local/bin/auth-turn", os.X_OK):
    raise ValueError("installed auth-turn gate must match the reviewed release")
directory = Path(sys.argv[1])
hosts = [("direct-main-0406", roster.resolve("main")),
         ("direct-basement-0406", roster.resolve("basement"))]
known_hosts = directory / "known_hosts"
known_hosts.write_text("".join(f"{host.id} {host.public_key}\n" for _, host in hosts))
profile = "".join(f"Host {alias}\n  HostName {host.address}\n  HostKeyAlias {host.id}\n  Port {host.port}\n"
                  for alias, host in hosts)
profile += f"""Host *
  User ntw
  IdentityFile {config_path(roster.key.handle)}
  IdentityAgent none
  IdentitiesOnly yes
  AddKeysToAgent no
  PubkeyAuthentication yes
  PreferredAuthentications publickey
  PasswordAuthentication no
  KbdInteractiveAuthentication no
  ForwardAgent no
  ClearAllForwardings yes
  ControlMaster no
  ControlPath none
  ControlPersist no
  StrictHostKeyChecking yes
  UserKnownHostsFile {config_path(known_hosts)}
  GlobalKnownHostsFile /dev/null
  KnownHostsCommand none
  VerifyHostKeyDNS no
  UpdateHostKeys no
  CheckHostIP no
  CanonicalizeHostname no
  ProxyCommand none
  ProxyJump none
  PermitLocalCommand no
  RequestTTY no
  ConnectTimeout 10
"""
(directory / "config").write_text(profile + gate)
known_hosts.chmod(0o600)
(directory / "config").chmod(0o600)
print(f"Seat {roster.seat.name}; reviewed key {roster.key.label}: {roster.key.fingerprint}")
for alias, host in hosts:
    print(f"{alias}: ntw@{host.address}:{host.port}; pin {host.fingerprint}")
print(f"Private profile: {directory / 'config'}")
PY
```

Inspect the two full public pins and selected handle path in this private profile against the owner-reviewed roster. The appended managed `Match exec` gate calls the installed absolute `auth-turn` before authentication. No ordinary host profile or hardware-based credential-selection match is included. `-F` below selects only this private configuration; it disables agents, forwarding, proxies and multiplexing without closing existing sessions.

Save the effective settings without opening a connection. Confirm each contains exactly the selected handle, the corresponding pinned host, user `ntw`, `identityagent none`, `forwardagent no` and `controlpath none`.

```bash
/usr/bin/ssh -F "$baseline_dir/config" -G direct-main-0406 > "$baseline_dir/main.effective"
/usr/bin/ssh -F "$baseline_dir/config" -G direct-basement-0406 > "$baseline_dir/basement.effective"
```

Immediately before the main test, inspect the queue and pending pkexec processes. An exit status of 1 from `pgrep` means no matching process. If any pkexec may be waiting, or the queue shows an active authentication, stop until it finishes. Repeat this inspection from scratch before the basement test.

```bash
/home/ntw/.local/bin/auth-turn list
pgrep -a -x pkexec
```

Announce: “Laptop 0406 will log in directly as ntw to main using the reviewed main pin. Expect its labelled PIN and touch cards; no pkexec may be waiting.” Then run only the main test:

```bash
if /usr/bin/env -u SSH_AUTH_SOCK -u SSH_AGENT_PID -u SSH_SK_PROVIDER -u SSH_SK_HELPER \
  -u SSH_SEAT_REQUEST -u SSH_SEAT_CONTEXT -u SSH_ASKPASS_PROMPT \
  SSH_ASKPASS=/home/ntw/.local/bin/omarchy-ssh-askpass SSH_ASKPASS_REQUIRE=force \
  /usr/bin/ssh -F "$baseline_dir/config" -- direct-main-0406 true \
  </dev/null 2> "$baseline_dir/main.stderr"; then baseline_status=0; else baseline_status=$?; fi
printf '%s\n' "$baseline_status" > "$baseline_dir/main.exit"
cat "$baseline_dir/main.stderr"
```

While its card is visible, inspect `/home/ntw/.local/bin/auth-turn list --json` from another terminal. Record the exact SSH PID/start, requester and destination entry. Record the observed PIN/touch labels and map their key-file label to the reviewed 0406 handle. The ordinary gate labels the destination with its reviewed transport address. It must match main's profile address; “unknown” or a different address fails. Require exit status 0 without password or keyboard-interactive fallback.

Only after main passes, repeat queue and pkexec inspection. Announce the equivalent laptop/0406 operation for basement and its reviewed pin. Then run the separate basement test:

```bash
if /usr/bin/env -u SSH_AUTH_SOCK -u SSH_AGENT_PID -u SSH_SK_PROVIDER -u SSH_SK_HELPER \
  -u SSH_SEAT_REQUEST -u SSH_SEAT_CONTEXT -u SSH_ASKPASS_PROMPT \
  SSH_ASKPASS=/home/ntw/.local/bin/omarchy-ssh-askpass SSH_ASKPASS_REQUIRE=force \
  /usr/bin/ssh -F "$baseline_dir/config" -- direct-basement-0406 true \
  </dev/null 2> "$baseline_dir/basement.stderr"; then baseline_status=0; else baseline_status=$?; fi
printf '%s\n' "$baseline_status" > "$baseline_dir/basement.exit"
cat "$baseline_dir/basement.stderr"
```

Record basement's queue entry, requester, reviewed address, key-file mapping, observed PIN/touch phases and exit status independently. Preserve the profile, known-host pins, both effective configurations, separate stderr/exit files and owner observations. These files contain no PIN. If either test fails, stop delegated acceptance and diagnose that baseline first. Do not close an existing master, change an ordinary SSH profile or enable forwarding to make a baseline pass.

## Validate both seats and return routes

Run at least two successive jobs per destination in every row through the same session. The session defaults to a finite 600-second lifetime; reuse never renews it. Jobs default to 600 seconds and one issued signature. The effective job expiry is the earlier of its requested deadline and the remaining session deadline. The launcher displays that expiry and budget before starting. Use a harmless owner-reviewed command such as `true` through the private helper, and record each remote exit status.

| Seat/key | R | Allowed D | Onward command | Physical result |
|---|---|---|---|---|
| Main / 0407 | laptop | ntw@main | `ssh-seat-remote main true` | Pending: two jobs |
| Main / 0407 | laptop | ntw@basement | `ssh-seat-remote basement true` | Pending: two jobs |
| Laptop / 0406 | main | ntw@laptop | `ssh-seat-remote laptop true` | Pending: two jobs |
| Laptop / 0406 | main | ntw@basement | `ssh-seat-remote basement true` | Pending: two jobs |

For example, on main after roster review and the opening announcement:

```bash
ssh-seat-session open --on laptop --ttl 600s
ssh-seat-session list
ssh-seat-job --on laptop --to ntw@basement --label validation-main-basement \
  --ttl 600s --signatures 1 -- ssh-seat-remote basement true
```

Opening a cold session performs one S-to-R authentication using the seat's handle and a private empty identity agent. The session captures the requester's signed binding without offering identities or signing. Each job then gets its own constrained signer and private Unix-socket forward over that connection. Opening a missing session through `ssh-seat-job` must announce the additional authentication.

For both successive jobs, require zero new outer authentications and exactly one labelled PIN-and-approval card plus one touch for each onward authentication. There must be no separate confirmation click and no PIN reuse. Require the reverse-seat rows to prompt on laptop with 0406 while main runs its own onward SSH. Record cold opening and warm input counts separately; software counters do not prove physical labels or touches.

Inspect and close only the feature session. On main, use `ssh-seat-session list` and `ssh-seat-session close --on laptop`; on laptop, use the corresponding `--on main` command. Closure cancels its active jobs. A lost master must fail without a new authentication prompt. Ordinary and herdr master settings remain outside this feature.

Submitted commands are noninteractive. Their stdin is `/dev/null`; transport stdin carries framing and disconnect detection. Do not use an interactive shell as the acceptance command.

## Verify direct transfers, exact names and checksums

Repeat all four seat/R/D rows above with files copied from R directly to D. Use a new owner-approved scratch directory on each endpoint. Include spaces, a single quote and a literal backslash in the source and destination names. Record the exact directory entries before and after, plus SHA256 at R and D. Require both exact names and equal digests; a successful rsync exit alone is insufficient.

The remote command uses `rsync --checksum -e ssh-seat-remote SOURCE D:DESTINATION`. Pass SOURCE and DESTINATION as distinct literal argv values after the job's `--`; quote them for the local shell. Do not add manual backslash escaping to remote path data.

Bootstrap forces `RSYNC_PROTECT_ARGS=1` and clears `RSYNC_OLD_ARGS`. Explicit `--old-args` and `--no-secluded-args` are refused. Record a separate refusal test for each override. The helper accepts rsync's generated leading `-l ntw` form but refuses connection-policy overrides.

Record endpoint connection evidence proving the transfer socket runs from R to D. Record that S receives status/output only, without streaming file payload. Do not enable payload/debug logging that might record sensitive file contents.

## Exercise denial and cleanup without changing ordinary policy

Run each negative as an isolated approved test. Announce it and check for pending pkexec before any possible key operation. Use only owned test jobs, sockets and process groups. Never kill an unrelated agent, connection or desktop process.

| Negative | Required observation |
|---|---|
| Root | CLI `--to root@D` refuses before key access. Agent-level validated bound-root regression also remains green; do not change root policy to create a live test. |
| Extra hop or unlisted D | A private third-hop/unlisted destination attempt refuses before signature/provider use. Do not enable general forwarding to construct it. |
| Missing or changed labels | Missing context, alias ambiguity, unknown pin, local bundle mismatch or old UI refuses before key access. A remote capability mismatch permits at most its separately counted outer authentication, then zero onward provider calls. Ordinary unrelated prompts retain their own labels. |
| Expiry | Use an explicit short TTL; expire while queued and during an active prompt. The card closes, owned children stop, runtime disappears and turn is released. No signature may return afterward. |
| Disconnect | Disconnect only the owned job transport during a prompt. Require the same complete cleanup without touching existing masters. |
| Lock | With owner present and explicit approval, lock the seat during each active prompt phase. Require cancellation; unlock does not resume the job. Invalid lock IPC also fails closed in simulated tests. |
| Budget | A job with one issued signature cannot issue a second. A failed login can consume that one signature. Explicit larger budgets must be positive finite integers. |
| Cancel | Escape on PIN-and-approval, post-PIN handoff and touch cancels the exact request. A stale cancel cannot dismiss the next job's card. |
| Output backpressure | An owned remote command fills an undrained output pipe. Expiry, cancel, lock and disconnect must still clean up promptly. |

If a safe live negative requires changing host authorization, adding credentials or weakening restrictions, leave it pending and use the existing simulated agent regression as limited evidence. Never silently substitute a test that does not reach the relevant validation layer.

An unconsumed PIN handoff expires within five seconds or the earlier job deadline. Cancellation, lock, disconnect and expiry destroy it. A consumed PIN cannot serve another request. Do not test this by entering a wrong PIN; retain the isolated dummy-provider evidence for that failure path.

Removing a signer, reaching TTL or exhausting budget prevents future signatures. It does not revoke an authenticated SSH session. The supervisor stops its own transport/job processes but cannot guarantee termination of a detached destination command. Admission ends at the completed callback acknowledgement; cancellation after that point cannot revoke an issued signature.

After every case inspect the queue, request-owned FIFOs, private runtime and owned process identities. Record the exact cleanup time and outcome. Stop on leaked turns, cards, groups or files. Preserve failure evidence without PINs before recovery.

## Roll back only the release feature

Retain `33dd196` and its rollback data through physical acceptance. Record the previous release before activation. After rollback approval, run the installed `omarchy-auth-prompts rollback --no-restart`. Rollback to the previous feature removes the new session launcher and restores that release's recorded files. Rollback to an ordinary release removes all optional seat launchers. Both preserve unrelated SSH configuration. A release digest mismatch refuses activation; do not bypass it by editing hashes on a real installation.

An older release may predate `RELEASE.json`; its existing rollback interface remains supported. The root-waiter compatibility guard still applies. Schedule any needed plugin restart with no authentication pending. Do not modify root PAM or sshd as part of this runbook.

## Keep simulated evidence separate from acceptance

The implementation suite uses fake HOME/runtime, stub helpers, disposable localhost sshd and the proof agent's dummy provider. Production packaging uses hashes and validate-only metadata checks. The production agent has not been executed by this preparation work.

All physical matrix rows, desktop observations, direct laptop baselines, live negatives and real endpoint transfer evidence are pending. Update machine notes only after observations exist. Record every skipped or unexecuted test and its reason. A staged candidate and a green simulated suite do not establish real-machine acceptance.
