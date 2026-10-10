# M4 part 1C: Python side and the laptop proof (Tasks 6–7)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

Part of [M4 part 1](2026-10-10-m4-part1-key-helper.md) (read it first: Global Constraints and Review Focus apply to every task here). Previous: [1B](2026-10-10-m4-part1b-device-helper.md). 

Task 7 needs the user at the laptop with each key in turn. **If the proof fails, part 2 is not written.**

---

### Task 6: The Python side knows the helper

**Files:**
- Modify: `lib/names.py`, `lib/settings.py:28-37`, `tests/conftest.py:33-45`
- Test: `tests/test_names.py`, `tests/test_settings.py`

**Interfaces:**
- Produces: `names.FRIENDLY["auth-prompts-fi"] == "security-key reader"`, `"auth-prompts-fi" in names.LIBFIDO2`; `settings.TOOLS["auth-prompts-fido2"] == (str(<repo>/bin/auth-prompts-fido2), "OMARCHY_AUTH_PROMPTS_FIDO2")`.

- [ ] **Step 0: Bring in `main`, and load the Python rules.** `main` moved after this branch began (`82af7e3` key recovery, `dc67919` card hold-back 1 s, `6188234` a new `confirm_scan` row in `lib/settings.py` and one assert in `tests/test_settings.py`). Merge or rebase as **decided with the user and the C2 session** (see the index, "Coordination"); `git merge-tree --write-tree main HEAD` reported no conflicts on 2026-10-10. Then read the writing-python skill (`/mnt/workspace/workspaces/agent-plugins/marketplace/plugins/writing-python/skills/writing-python/SKILL.md`): this repo's `pyproject.toml` already adopts its strict config (ruff + basedpyright `strict`), so `make gate` is the gate.

- [ ] **Step 1: Failing tests.** In `tests/test_names.py` add a row to the parametrized table:
```python
    ("auth-prompts-fi", "security-key reader", "security-key reader (auth-prompts-fi, pid 4120)"),
```
and a test:
```python
def test_helper_is_a_libfido2_program() -> None:
    assert names.is_libfido2("auth-prompts-fi")
```
In `tests/test_settings.py`:
```python
def test_fido2_helper_tool_is_stubbable(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    stub = tmp_path / "helper"
    stub.write_text("#!/bin/sh\n")
    stub.chmod(0o755)
    monkeypatch.setenv("OMARCHY_AUTH_PROMPTS_FIDO2", str(stub))
    assert settings.tool("auth-prompts-fido2") == str(stub)
    assert settings.TOOLS["auth-prompts-fido2"][0].endswith("/bin/auth-prompts-fido2")
```
(Check the existing `test_settings.py` for how other tools are tested and copy its exact fixtures/imports.)

- [ ] **Step 2: Run → fail.** `OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_names.py tests/test_settings.py`

- [ ] **Step 3: Implement.** `lib/names.py`: add `"auth-prompts-fi": "security-key reader",` to `FRIENDLY` and `"auth-prompts-fi"` to `LIBFIDO2`, with a comment: `# auth-prompts-fido2 (M4), truncated to 15 by the kernel; takes the libfido2 device lock`. `lib/settings.py` `TOOLS`: 
```python
    "auth-prompts-fido2": (str(Path(__file__).resolve().parent.parent / "bin/auth-prompts-fido2"),
                           "OMARCHY_AUTH_PROMPTS_FIDO2"),
```
`tests/conftest.py`: add `"OMARCHY_AUTH_PROMPTS_FIDO2",` and `"OMARCHY_AUTH_PROMPTS_FIDO2_FAKE",` to `TEST_VARS`.

- [ ] **Step 4: `make gate && make test` → PASS** (the existing test that iterates `settings.TOOLS` must still pass with the new entry). `lib/key_recovery.py` (from `main`) needs no change: its `idle()` refuses while **any** process holds or has open a FIDO node (`fido_locks`), whatever its name, so a running `auth-prompts-fido2` blocks a port reset, which is correct; `tests/test_key_recovery.py` already covers "an opener present → not idle".
- [ ] **Step 4b: Review** — dispatch the writing-python `python-reviewer` agent on the changed Python files with the gate output; fix what it reports, rerun the gate.

- [ ] **Step 5: Commit**

```bash
git add lib/names.py lib/settings.py tests/conftest.py tests/test_names.py tests/test_settings.py
git commit -m "M4: names.py and settings.py know auth-prompts-fido2"
```

---

### Task 7: The laptop proof (stop-gate for everything after)

**Files:**
- Create: `tools/fido2-luks-proof` (mode 0755)
- Modify: `machines/omarchy-legion-laptop.md`

**Proves:** a LUKS2 slot made by `systemd-cryptenroll --fido2-with-client-pin=yes` opens with `auth-prompts-fido2 secret`'s passphrase; `probe` finds the credential on the enrolled key and not on the other, both without a touch.

- [ ] **Step 1: The tool** (`shellcheck`-clean):
```bash
#!/usr/bin/env bash
# fido2-luks-proof: does auth-prompts-fido2's secret open a LUKS2 slot that systemd-cryptenroll made?
#
# Run by the user, in their own terminal, with exactly ONE security key plugged in and no pkexec,
# sudo or SSH login waiting on the key. Works only on a throwaway 64 MiB file in a fresh temporary
# directory, with a random throwaway passphrase; never touches a disk. The PIN is read without echo
# and handed to the helper on a pipe; the computed passphrase goes from the helper straight into
# `cryptsetup --test-passphrase` through a pipe and is never printed or written.
#
#   fido2-luks-proof            enroll a scratch slot with the plugged-in key, then open it
#   fido2-luks-proof --other    (after swapping keys) the other key must NOT be found, no touch
#
# Exit 0: PASS. Anything else: FAIL, with the failing step named.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
helper=${AUTH_PROMPTS_FIDO2:-$here/auth-prompts-fido2}
py=/usr/bin/python3
state=${XDG_RUNTIME_DIR:?XDG_RUNTIME_DIR not set}/fido2-luks-proof

step() { printf '\n== %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'PASS: %s\n' "$*"; }

[[ -x $helper ]] || fail "helper not found at $helper"
[[ ${OMARCHY_AUTH_PROMPTS_TEST:-} == 1 ]] && fail "test mode is set; this tool only runs against a real key"

step "nothing else may be using the key"
if pgrep -x pkexec >/dev/null || pgrep -x sudo >/dev/null || pgrep -x ssh-sk-helper >/dev/null; then
  fail "a pkexec, sudo or SSH login is running; finish it first"
fi
devices=$("$helper" list) || fail "helper list"
count=$($py -I -c 'import json,sys; print(len(json.load(sys.stdin)))' <<<"$devices")
[[ $count == 1 ]] || fail "exactly one security key must be plugged in (found $count)"
# list keeps keys whose read failed (with an "error"): refuse rather than guess.
$py -I -c 'import json,sys; sys.exit(any("error" in d for d in json.load(sys.stdin)))' <<<"$devices" \
  || fail "the key did not answer cleanly: $devices"
dev=$($py -I -c 'import json,sys; print(json.load(sys.stdin)[0]["path"])' <<<"$devices")
aaguid=$($py -I -c 'import json,sys; print(json.load(sys.stdin)[0]["aaguid"])' <<<"$devices")
pass "one key: $dev (aaguid $aaguid)"

step "the key answers normally (a wedged key, e.g. 'CTAP channel busy', needs a replug first)"
info=$("$helper" info --device "$dev") || fail "the key did not answer; unplug it, plug it back in, rerun"
retries=$($py -I -c 'import json,sys; print(json.load(sys.stdin)["pin_retries"])' <<<"$info")
[[ $retries =~ ^[0-9]+$ ]] || fail "no PIN retry count from the key ($retries); replug and rerun"
(( retries > 3 )) || fail "only $retries PIN tries left on this key; don't spend them here"
pass "key healthy, $retries PIN tries left"

if [[ ${1:-} == --other ]]; then
  [[ -f $state/probe.json ]] || fail "run without --other first (no saved probe)"
  step "probe the saved credential against this key (no touch)"
  out=$("$helper" probe --device "$dev" <"$state/probe.json") || fail "probe errored"
  [[ $out == '{"present":false}' ]] || fail "the other key claims the credential: $out"
  pass "the other key is told apart without a touch"
  rm -rf "$state"
  exit 0
fi

rm -rf "$state"
mkdir -p "$state" && chmod 700 "$state"
work=$(mktemp -d "$state/work.XXXXXX")
trap 'shred -u "$work"/pass "$work"/token.json 2>/dev/null || true; rm -rf "$work"' EXIT

step "scratch LUKS2 file with a random throwaway passphrase"
truncate -s 64M "$work/img"
head -c 32 /dev/urandom | base64 | tr -d '\n' >"$work/pass"
cryptsetup luksFormat --type luks2 --batch-mode --key-file "$work/pass" "$work/img" \
  || fail "luksFormat on a file (if it needs root here, stop and decide with the user)"
pass "formatted"

step "systemd-cryptenroll: PIN slot on this key (type the key's PIN, then touch it)"
systemd-cryptenroll --fido2-device="$dev" --fido2-with-client-pin=yes \
  --unlock-key-file="$work/pass" "$work/img" || fail "systemd-cryptenroll"
pass "enrolled"

step "read the token systemd wrote"
cryptsetup token export --token-id 0 "$work/img" >"$work/token.json" || fail "token export"
$py -I - "$work/token.json" "$work/slot.json" "$work/probe.json" "$work/keyslot" <<'PY' || fail "token parse"
import json, sys
t = json.load(open(sys.argv[1]))
assert t["type"] == "systemd-fido2", t["type"]
slot = {
    "rp": t.get("fido2-rp", "io.systemd.cryptsetup"),
    "credential": t["fido2-credential"],
    "salt": t["fido2-salt"],
    "client_pin_required": t["fido2-clientPin-required"],
    "up_required": t["fido2-up-required"],
    "uv_required": t.get("fido2-uv-required"),
}
json.dump(slot, open(sys.argv[2], "w"))
json.dump({"rp": slot["rp"], "credential": slot["credential"]}, open(sys.argv[3], "w"))
open(sys.argv[4], "w").write(t["keyslots"][0])
print(f"keyslot {t['keyslots'][0]}, clientPin {slot['client_pin_required']}, up {slot['up_required']}, uv {slot['uv_required']}")
PY
pass "token read"

step "probe: the credential is on this key (no touch)"
out=$("$helper" probe --device "$dev" <"$work/probe.json") || fail "probe errored"
[[ $out == '{"present":true}' ]] || fail "probe says $out"
pass "found without a touch"

step "secret: type the PIN again (not shown), then touch the key"
read -rsp "PIN: " pin
echo
set +e
"$helper" secret --device "$dev" --pin-fd 3 3< <(printf '%s' "$pin") <"$work/slot.json" \
  | $py -I -c 'import json,sys; sys.stdout.write(json.load(sys.stdin)["passphrase"])' \
  | cryptsetup open --test-passphrase --key-slot "$(cat "$work/keyslot")" --key-file - "$work/img"
codes=("${PIPESTATUS[@]}")
set -e
unset pin
[[ ${codes[0]} == 0 ]] || fail "helper secret exited ${codes[0]}"
[[ ${codes[2]} == 0 ]] || fail "cryptsetup refused the passphrase (exit ${codes[2]})"
pass "the helper's passphrase opens the slot systemd-cryptenroll made"

cp "$work/probe.json" "$state/probe.json"
printf '\nALL PASS. Now unplug this key, plug in the other one, and run: %s --other\n' "$0"
```

- [ ] **Step 2: Check without a key** — `bash -n tools/fido2-luks-proof && shellcheck tools/fido2-luks-proof`; `OMARCHY_AUTH_PROMPTS_TEST=1 tools/fido2-luks-proof` must print `FAIL: test mode is set…` and create nothing.

- [ ] **Step 3: Ship to the laptop** — `make build-rust`; check `ssh -O check laptop` (reopen only with `yk-ssh -fN laptop`, nothing pending); `ssh laptop pacman -Q libfido2 cryptsetup systemd` (expect libfido2 1.17.0, cryptsetup 2.8.7, systemd 261); `ssh laptop mkdir -p m4-proof && scp bin/auth-prompts-fido2 tools/fido2-luks-proof laptop:m4-proof/`.

- [ ] **Step 4: The user runs it at the laptop** (the tool first checks the key answers normally and has more than 3 PIN tries; a key wedged as on 2026-10-09, "CTAP channel busy", needs a physical replug first), in their own terminal, one key plugged in, nothing pending: `~/m4-proof/fido2-luks-proof`; then swaps keys and runs `~/m4-proof/fido2-luks-proof --other`. Record the PASS/FAIL lines (no secrets) in `machines/omarchy-legion-laptop.md` under "M4 proof (date)".

- [ ] **Step 5: Decide** — both PASS → part 2 may be written. Any FAIL → stop; compare the fake's recorded plan with systemd's source before changing anything. If `luksFormat` or `systemd-cryptenroll` refuses to run on a file without root, stop and decide with the user (never `sudo` from the tool).

- [ ] **Step 6: Commit**
```bash
git add tools/fido2-luks-proof machines/omarchy-legion-laptop.md
git commit -m "M4: laptop proof tool and its result"
```

