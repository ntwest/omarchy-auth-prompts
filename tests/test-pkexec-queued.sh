#!/bin/bash
# Tests for bin/pkexec-queued in test mode with a fake pkexec: never touches polkit, a security
# key, the real runtime dir or the real events log.
# Run: tests/test-pkexec-queued.sh
set -u
here=$(cd "$(dirname "$0")/.." && pwd)
tool=$here/bin/pkexec-queued
at=$here/bin/auth-turn
# The queue inspects /proc/locks for the runtime lock's device and inode.
if [[ -n ${AUTH_PROMPTS_TEST_SCRATCH:-} ]]; then
    tmp=$(mktemp -d /tmp/x.XXXXXX) || exit
else
    tmp=$(mktemp -d) || exit
fi
trap 'rm -rf "$tmp"' EXIT
export HOME=$tmp/home; mkdir "$HOME"
export OMARCHY_AUTH_PROMPTS_TEST=1 OMARCHY_AUTH_PROMPTS_RUNTIME=$tmp/run/omarchy-auth-prompts
export OMARCHY_AUTH_PROMPTS_STATE=$tmp/state
unset OMARCHY_AUTH_PROMPTS_NOTIFY OMARCHY_AUTH_PROMPTS_FIDO2_TOKEN OMARCHY_AUTH_TURN_LOG
unset OMARCHY_PRIVILEGE_TEST_ROUTER OMARCHY_PRIVILEGE_TEST_DISPATCHER OMARCHY_PRIVILEGE_TEST_SSH_DISPATCHER
# Keep wrapper behavior tests independent of this machine's installed privilege state.
# Lifecycle decisions are covered by tests/test_privilege_maintenance.py fixtures.
printf '#!/bin/sh\nprintf "local\\n"\n' > "$tmp/local-router"
chmod +x "$tmp/local-router"
export OMARCHY_PRIVILEGE_TEST_ROUTER=$tmp/local-router
fails=0
check() { if [[ $2 == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: expected '$3', got '$2'"; fails=$((fails+1)); fi; }

# Fake pkexec: logs start/end with a timestamp, sleeps, exits with the code in $FAKE_RC.
cat > "$tmp/pkexec" <<'F'
#!/bin/bash
echo "start $* $(date +%s.%N)" >> "$FAKE_LOG"
if [[ -n ${FAKE_ENV_LOG:-} ]]; then
  printf '%s' "${OMARCHY_AUTH_AGENT_CONTEXT-absent}" > "$FAKE_ENV_LOG"
fi
sleep "${FAKE_SLEEP:-0}"
echo "end $* $(date +%s.%N)" >> "$FAKE_LOG"
exit "${FAKE_RC:-0}"
F
chmod +x "$tmp/pkexec"
export PKEXEC=$tmp/pkexec FAKE_LOG=$tmp/log

# 1. Arguments and exit code pass through.
FAKE_RC=3 "$tool" /usr/bin/true a "b c" 2>/dev/null; rc=$?
check "exit code passes through" "$rc" 3
check "arguments pass through" "$(head -1 "$tmp/log" | cut -d' ' -f2-5)" "/usr/bin/true a b c"

# 2. Two concurrent calls run one after the other, not overlapping.
: > "$tmp/log"
FAKE_SLEEP=1 "$tool" first 2>/dev/null & p1=$!
sleep 0.3
FAKE_SLEEP=0 "$tool" second 2>"$tmp/err2" & p2=$!
wait $p1 $p2
order=$(awk '{print $1"-"$2}' "$tmp/log" | tr '\n' ' ')
check "second waits for first" "$order" "start-first end-first start-second end-second "
grep -q "waiting for another authentication to finish" "$tmp/err2"; check "waiting message shown" "$?" 0

# 3. No message when nothing is waiting.
"$tool" solo 2>"$tmp/err3"; check "silent when free" "$(cat "$tmp/err3")" ""

# Optional agent display context must not reach the elevated command.
OMARCHY_AUTH_AGENT_CONTEXT='{"agent":"Codex","reason":"test"}' FAKE_ENV_LOG="$tmp/agent-env" "$tool" context 2>/dev/null
check "agent context removed before pkexec" "$(cat "$tmp/agent-env")" "absent"

# 4. Timeout: gives up with exit 75, does not run pkexec, logs in the test state dir.
: > "$tmp/log"
FAKE_SLEEP=3 "$tool" holder 2>/dev/null & p1=$!
sleep 0.3
PKEXEC_QUEUED_WAIT=1 "$tool" late 2>"$tmp/err4"; rc=$?
wait $p1
check "timeout exit code" "$rc" 75
grep -q "^start late" "$tmp/log"; check "timed-out call never ran" "$?" 1
grep -q "gave up" "$tmp/err4"; check "timeout message" "$?" 0
grep -q '"kind": "pkexec-turn-timeout"' "$tmp/state/events.log"; check "timeout logged in the test state dir" "$?" 0

# 5. Cancelling a waiting caller: it exits, never runs pkexec, and the queue still works.
: > "$tmp/log"
FAKE_SLEEP=2 "$tool" holder 2>/dev/null & p1=$!
sleep 0.3
"$tool" cancelled 2>/dev/null & p2=$!
sleep 0.3
kill -TERM $p2; wait $p2; rc=$?
check "killed waiter exits non-zero" "$((rc != 0))" 1
"$tool" after 2>/dev/null & p3=$!
wait $p1 $p3
grep -q "^start cancelled" "$tmp/log"; check "killed waiter never ran pkexec" "$?" 1
order=$(awk '{print $1"-"$2}' "$tmp/log" | tr '\n' ' ')
check "next caller still runs after the holder" "$order" "start-holder end-holder start-after end-after "

# 6. A held SSH turn makes pkexec-queued wait, and the waiting line names it.
: > "$tmp/log"
sleep 2 & holder=$!
"$at" register --kind ssh --pid $holder --label "root@h" >/dev/null
"$tool" after-ssh 2>"$tmp/err6" & p=$!
sleep 0.7
grep -q "^start after-ssh" "$tmp/log"; check "pkexec waits behind an ssh turn" "$?" 1
wait $holder; wait $p
grep -q "^start after-ssh" "$tmp/log"; check "pkexec runs after the ssh turn" "$?" 0
grep -q "root@h" "$tmp/err6"; check "waiting line names the ssh login" "$?" 0

# 6b. A live polkit request (a D-Bus client's, say) makes pkexec-queued wait, whatever its ticket:
#     Quickshell runs one flow at a time.
: > "$tmp/log"
sleep 2 & companion=$!
/usr/bin/python3 -I -c 'import sys; sys.path[:0] = [sys.argv[1] + "/lib", sys.argv[1] + "/polkit-dialog"]
import turns; turns.TurnList().register_polkit(int(sys.argv[2]), "Authentication is needed to mount", "", agent=(1, 1), token="auth-1", limit=60)' "$here" $companion
"$tool" after-polkit 2>"$tmp/err6b" & p=$!
sleep 0.7
grep -q "^start after-polkit" "$tmp/log"; check "pkexec waits while a polkit request is live" "$?" 1
wait $companion; wait $p
grep -q "^start after-polkit" "$tmp/log"; check "pkexec runs once the polkit request is over" "$?" 0
grep -q "Authentication is needed to mount" "$tmp/err6b"; check "waiting line names the polkit request" "$?" 0

# 6c. A click on the waiting notification (auth-turn cancel) ends the wait: 130, no pkexec.
: > "$tmp/log"
sleep 3 & holder=$!
"$at" register --kind ssh --pid $holder --label "root@h" >/dev/null
"$tool" clicked 2>/dev/null & p=$!
sleep 0.7
seq=$("$at" list --json | /usr/bin/python3 -c 'import json,sys; print([e for e in json.load(sys.stdin)["entries"] if e["kind"] == "pkexec"][0]["seq"])')
start=$("$at" list --json | /usr/bin/python3 -c 'import json,sys; print([e for e in json.load(sys.stdin)["entries"] if e["kind"] == "pkexec"][0]["pid_start"])')
"$at" cancel --seq "$seq" --start "$start" >/dev/null
wait $p; rc=$?
check "a cancelled wait exits 130" "$rc" 130
grep -q "^start clicked" "$tmp/log"; check "a cancelled wait never runs pkexec" "$?" 1
kill $holder 2>/dev/null; wait $holder 2>/dev/null

# 7. auth-turn missing: the plain flock still serialises.
# These copied standalone wrappers have no adjacent release lib; use the test-only classifier.
: > "$tmp/log"
mkdir "$tmp/solo"; cp "$tool" "$tmp/solo/pkexec-queued"
FAKE_SLEEP=1 "$tmp/solo/pkexec-queued" fb-first 2>/dev/null & p1=$!
sleep 0.3
"$tmp/solo/pkexec-queued" fb-second 2>/dev/null & p2=$!
wait $p1 $p2
order=$(awk '{print $1"-"$2}' "$tmp/log" | tr '\n' ' ')
check "fallback when auth-turn is missing" "$order" "start-fb-first end-fb-first start-fb-second end-fb-second "

# 8. auth-turn crashes (a traceback, exit 1): falls back and still runs; 75 only on a timeout.
: > "$tmp/log"
mkdir "$tmp/broken"; cp "$tool" "$tmp/broken/pkexec-queued"
printf '#!/bin/sh\ncase $1 in register) echo 5 ;; wait) echo Traceback >&2; exit 1 ;; esac\nexit 0\n' > "$tmp/broken/auth-turn"
chmod +x "$tmp/broken/auth-turn"
"$tmp/broken/pkexec-queued" crashed 2>/dev/null; rc=$?
check "auth-turn crash falls back" "$rc" 0
grep -q "^start crashed" "$tmp/log"; check "pkexec ran after the crash" "$?" 0

# 9. auth-turn wait says timeout (75): exit 75, pkexec never runs.
: > "$tmp/log"
mkdir "$tmp/late"; cp "$tool" "$tmp/late/pkexec-queued"
printf '#!/bin/sh\ncase $1 in register) echo 5 ;; wait) exit 75 ;; esac\nexit 0\n' > "$tmp/late/auth-turn"
chmod +x "$tmp/late/auth-turn"
"$tmp/late/pkexec-queued" timed-out 2>/dev/null; rc=$?
check "75 from wait is a timeout" "$rc" 75
grep -q "^start timed-out" "$tmp/log"; check "timed-out call never ran" "$?" 1

# 10. Test flag with a runtime under /run/user: refuses, runs nothing.
: > "$tmp/log"
OMARCHY_AUTH_PROMPTS_RUNTIME=/run/user/$(id -u)/omarchy-auth-prompts "$tool" refused 2>/dev/null; rc=$?
check "test flag without a test runtime refuses" "$rc" 1
grep -q "^start refused" "$tmp/log"; check "refused call never ran" "$?" 1

# 11. The lock and the queue live in the (test) runtime dir, which is private.
check "runtime dir mode" "$(stat -c %a "$OMARCHY_AUTH_PROMPTS_RUNTIME")" 700
check "lock in the runtime dir" "$(test -e "$OMARCHY_AUTH_PROMPTS_RUNTIME/pkexec.lock" && echo yes)" yes
check "queue in the runtime dir" "$(test -d "$OMARCHY_AUTH_PROMPTS_RUNTIME/turns" && echo yes)" yes

# 11b. The lock is created 0600 under the caller's ordinary umask 022, and the command still runs
#      with that umask. The remote-privilege relay refuses any other lock mode.
lock=$OMARCHY_AUTH_PROMPTS_RUNTIME/pkexec.lock
rm -f "$lock"
cat > "$tmp/pkexec-umask" <<'F'
#!/bin/bash
umask > "$FAKE_UMASK_LOG"
F
chmod +x "$tmp/pkexec-umask"
(umask 022; PKEXEC=$tmp/pkexec-umask FAKE_UMASK_LOG=$tmp/umask "$tool" created 2>/dev/null)
check "lock created 0600 under umask 022" "$(stat -c %a "$lock")" 600
check "command keeps the caller's umask" "$(cat "$tmp/umask")" 0022

# 11c. A legacy 0644 lock is repaired in place: same inode, mode 0600.
chmod 644 "$lock"; inode=$(stat -c %i "$lock")
(umask 022; "$tool" repaired 2>/dev/null)
check "legacy lock repaired to 0600" "$(stat -c %a "$lock")" 600
check "legacy lock keeps its inode" "$(stat -c %i "$lock")" "$inode"

# 11d. Repair happens while another caller holds the lock, without replacing the held inode.
#      The copy has no auth-turn beside it, so the waiter reaches the lock itself (as in 7) and
#      repairs it before blocking in flock, while the holder still holds that inode.
mkdir "$tmp/held"; cp "$tool" "$tmp/held/pkexec-queued"
: > "$tmp/log"
FAKE_SLEEP=1.5 "$tmp/held/pkexec-queued" holder 2>/dev/null & p1=$!
sleep 0.3
chmod 644 "$lock"
"$tmp/held/pkexec-queued" waiter 2>/dev/null & p2=$!
sleep 0.4
check "held lock repaired to 0600 while still held" "$(stat -c %a "$lock")" 600
check "waiter has not run while the lock is held" "$(grep -c '^start waiter' "$tmp/log")" 0
wait $p1 $p2
check "held lock keeps its inode" "$(stat -c %i "$lock")" "$inode"
check "repair keeps serialisation" "$(awk '{print $1"-"$2}' "$tmp/log" | tr '\n' ' ')" "start-holder end-holder start-waiter end-waiter "

# 12. auth-turn mark fails: the entry is released (it would block every prompt while the command
#     runs), and pkexec still runs.
: > "$tmp/log"
mkdir "$tmp/nomark"; cp "$tool" "$tmp/nomark/pkexec-queued"
printf '#!/bin/sh\necho "$*" >> %s\ncase $1 in register) echo 5 ;; mark) exit 1 ;; esac\nexit 0\n' "$tmp/nomark/calls" > "$tmp/nomark/auth-turn"
chmod +x "$tmp/nomark/auth-turn"
"$tmp/nomark/pkexec-queued" unmarked 2>/dev/null; rc=$?
check "mark failure still runs pkexec" "$rc" 0
grep -q "^start unmarked" "$tmp/log"; check "pkexec ran after the mark failure" "$?" 0
grep -qx "release 5" "$tmp/nomark/calls"; check "mark failure releases the entry" "$?" 0
# 13. The optional privilege feature classifies before taking the ordinary local turn.  The
# router test seam exists only under OMARCHY_AUTH_PROMPTS_TEST: production reads the root-owned
# installed/mode state itself.  Its four outputs are local, remote, refuse, and an invalid
# output (which must also refuse).  A remote route uses a dedicated dispatcher; it never runs
# local pkexec as a fallback.
cat > "$tmp/privilege-router" <<'F'
#!/bin/bash
set -u
echo "$*" >> "$ROUTE_LOG"
case "${ROUTER_REPLY:?}" in
  local|remote|refuse) printf '%s\n' "$ROUTER_REPLY" ;;
  *) printf '%s\n' "$ROUTER_REPLY" ;;
esac
F
chmod +x "$tmp/privilege-router"
cat > "$tmp/privilege-dispatch" <<'F'
#!/bin/bash
set -u
echo "$*" >> "$REMOTE_LOG"
exit "${REMOTE_RC:-0}"
F
chmod +x "$tmp/privilege-dispatch"
export ROUTE_LOG=$tmp/route-log REMOTE_LOG=$tmp/remote-log

# A local routing decision preserves the exact local wrapper behavior.
: > "$tmp/log"
"$tool" legacy-local 2>/dev/null; rc=$?
check "local classification stays local" "$rc" 0
grep -q "^start legacy-local" "$tmp/log"; check "local classification runs pkexec" "$?" 0

# Explicitly closed/disabled scope likewise remains local, but the installed router must be
# consulted rather than inferred from a user-provided route name.
: > "$tmp/log"; : > "$ROUTE_LOG"
OMARCHY_PRIVILEGE_TEST_ROUTER=$tmp/privilege-router ROUTER_REPLY=local "$tool" disabled-local 2>/dev/null; rc=$?
check "explicitly disabled stays local" "$rc" 0
grep -q '^classify ' "$ROUTE_LOG"; check "disabled uses installed classifier" "$?" 0
grep -q "^start disabled-local" "$tmp/log"; check "disabled runs pkexec" "$?" 0

# A verified remote scope goes only to the dedicated dispatcher and never reaches the local
# command.  The dispatcher is a deterministic test stub, not SSH or a broker process.
: > "$tmp/log"; : > "$ROUTE_LOG"; : > "$REMOTE_LOG"
OMARCHY_PRIVILEGE_TEST_ROUTER=$tmp/privilege-router OMARCHY_PRIVILEGE_TEST_DISPATCHER=$tmp/privilege-dispatch ROUTER_REPLY=remote "$tool" scoped-remote 2>/dev/null; rc=$?
check "scoped remote dispatches" "$rc" 0
grep -q '^classify ' "$ROUTE_LOG"; check "remote scope classified" "$?" 0
grep -q "^scoped-remote" "$REMOTE_LOG"; check "remote scope reaches dispatcher" "$?" 0
grep -q "^start scoped-remote" "$tmp/log"; check "remote scope never runs local pkexec" "$?" 1

# A hinted ordinary SSH request uses its own on-demand adapter. Neither local polkit nor
# the already-scoped dispatcher can replace that adapter when it fails.
cat > "$tmp/ssh-dispatch" <<'F'
#!/bin/bash
set -u
{
  printf 'argc=%s\n' "$#"
  printf 'arg=<%s>\n' "$@"
} >> "$SSH_ENTRY_LOG"
exit "${SSH_ENTRY_RC:-0}"
F
chmod +x "$tmp/ssh-dispatch"
export SSH_ENTRY_LOG=$tmp/ssh-entry-log
for expected in 0 69; do
  : > "$tmp/log"; : > "$REMOTE_LOG"; : > "$SSH_ENTRY_LOG"
  OMARCHY_PRIVILEGE_TEST_ROUTER=$tmp/privilege-router OMARCHY_PRIVILEGE_TEST_SSH_DISPATCHER=$tmp/ssh-dispatch OMARCHY_PRIVILEGE_TEST_DISPATCHER=$tmp/privilege-dispatch ROUTER_REPLY=ssh SSH_ENTRY_RC=$expected "$tool" ssh-on-demand "two words" 2>/dev/null; rc=$?
  check "SSH entry preserves adapter exit $expected" "$rc" "$expected"
  check "SSH entry preserves separate arguments" "$(cat "$SSH_ENTRY_LOG")" $'argc=2\narg=<ssh-on-demand>\narg=<two words>'
  check "SSH entry never runs local pkexec" "$(wc -c < "$tmp/log")" 0
  check "SSH entry never uses scoped dispatcher" "$(wc -c < "$REMOTE_LOG")" 0
done

# Any enabled-but-unavailable, malformed, rollback, unknown scoped, or invalid classification
# is refusal.  No case is allowed to fall through to the ordinary local wrapper.
for state in refuse malformed enabled-unavailable rollback unknown-scoped; do
  : > "$tmp/log"; : > "$ROUTE_LOG"; : > "$REMOTE_LOG"
  OMARCHY_PRIVILEGE_TEST_ROUTER=$tmp/privilege-router OMARCHY_PRIVILEGE_TEST_DISPATCHER=$tmp/privilege-dispatch ROUTER_REPLY=$state "$tool" "refuse-$state" 2>/dev/null; rc=$?
  check "${state} classification refuses" "$((rc != 0))" 1
  grep -q '^classify ' "$ROUTE_LOG"; check "${state} consults classifier" "$?" 0
  grep -q "^start refuse-$state" "$tmp/log"; check "${state} never runs local pkexec" "$?" 1
  grep -q "^refuse-$state" "$REMOTE_LOG"; check "${state} never dispatches remotely" "$?" 1
done

echo; [[ $fails == 0 ]] && echo "all passed" || { echo "$fails failed"; exit 1; }
