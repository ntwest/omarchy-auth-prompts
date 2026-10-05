#!/bin/bash
# Tests for bin/pkexec-queued with a fake pkexec: never touches polkit or a security key.
# Run: tests/test-pkexec-queued.sh
set -u
here=$(cd "$(dirname "$0")/.." && pwd)
tool=$here/bin/pkexec-queued
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
export XDG_RUNTIME_DIR=$tmp/run; mkdir -m 700 "$XDG_RUNTIME_DIR"
fails=0
check() { if [[ $2 == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: expected '$3', got '$2'"; fails=$((fails+1)); fi; }

# Fake pkexec: logs start/end with a timestamp, sleeps, exits with the code in $FAKE_RC.
cat > "$tmp/pkexec" <<'F'
#!/bin/bash
echo "start $* $(date +%s.%N)" >> "$FAKE_LOG"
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
sleep 0.2
FAKE_SLEEP=0 "$tool" second 2>"$tmp/err2" & p2=$!
wait $p1 $p2
order=$(awk '{print $1"-"$2}' "$tmp/log" | tr '\n' ' ')
check "second waits for first" "$order" "start-first end-first start-second end-second "
grep -q "waiting for another pkexec" "$tmp/err2"; check "waiting message shown" "$?" 0

# 3. No message when nothing is waiting.
"$tool" solo 2>"$tmp/err3"; check "silent when free" "$(cat "$tmp/err3")" ""

# 4. Timeout: gives up with exit 75 and does not run pkexec.
: > "$tmp/log"
FAKE_SLEEP=3 "$tool" holder 2>/dev/null & p1=$!
sleep 0.2
PKEXEC_QUEUED_WAIT=1 "$tool" late 2>"$tmp/err4"; rc=$?
wait $p1
check "timeout exit code" "$rc" 75
grep -q "^start late" "$tmp/log"; check "timed-out call never ran" "$?" 1
grep -q "gave up" "$tmp/err4"; check "timeout message" "$?" 0

# 5. Cancelling a waiting caller: it exits, never runs pkexec, and the queue still works.
: > "$tmp/log"
FAKE_SLEEP=2 "$tool" holder 2>/dev/null & p1=$!
sleep 0.2
"$tool" cancelled 2>/dev/null & p2=$!
sleep 0.3
kill -TERM $p2; wait $p2; rc=$?
check "killed waiter exits non-zero" "$((rc != 0))" 1
"$tool" after 2>/dev/null & p3=$!
wait $p1 $p3
grep -q "^start cancelled" "$tmp/log"; check "killed waiter never ran pkexec" "$?" 1
order=$(awk '{print $1"-"$2}' "$tmp/log" | tr '\n' ' ')
check "next caller still runs after the holder" "$order" "start-holder end-holder start-after end-after "

# 6. Lock file lives in the project runtime dir, which is private.
check "runtime dir mode" "$(stat -c %a "$XDG_RUNTIME_DIR/omarchy-auth-prompts")" 700

echo; [[ $fails == 0 ]] && echo "all passed" || { echo "$fails failed"; exit 1; }
