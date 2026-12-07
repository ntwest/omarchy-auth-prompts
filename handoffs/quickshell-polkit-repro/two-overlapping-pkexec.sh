#!/usr/bin/env bash
# Reproduce the Quickshell polkit agent's lost request: two overlapping pkexec calls.
#
# Uses plain pkexec on purpose (not pkexec-queued), so the agent sees both at once.
# Run it with nothing else authenticating, and no libfido2 tool (ykman, fido2-*, ssh with a
# security key) running. Do not approve anything until the script says both requests are open,
# or the requests will not overlap and an unpatched shell will pass. Then approve each dialog.
#
# Quickshell 0.3.1-1:   one of the two pkexec calls is never answered (which one depends on the
#                       order the hidden and the shown request finish) and the script reports FAIL.
#                       The orphaned request's PAM helper keeps running inside the shell and may
#                       hold the key: run omarchy-restart-shell before anything else authenticates.
# Quickshell 0.3.1-1.1: the dialogs come one after the other and both exit 0.
set -u

timeout_s=${1:-180}
if [[ ! $timeout_s =~ ^[1-9][0-9]*$ ]]; then
  echo "usage: $0 [timeout-seconds]" >&2
  exit 64
fi

timeout -k 5 "$timeout_s" pkexec /usr/bin/true APPROVE-1 &
a=$!
sleep 2
timeout -k 5 "$timeout_s" pkexec /usr/bin/true APPROVE-2 &
b=$!
sleep 1
echo "Both requests are open. Approve each dialog now (${timeout_s}s limit for both)."

wait "$a"
rc_a=$?
wait "$b"
rc_b=$?

# timeout(1) exits 124 when it had to kill pkexec (137 if it needed SIGKILL).
echo "A exit $rc_a, B exit $rc_b"
if [[ $rc_a -eq 0 && $rc_b -eq 0 ]]; then
  echo "PASS: both requests were answered"
elif [[ $rc_a -eq 124 || $rc_b -eq 124 || $rc_a -eq 137 || $rc_b -eq 137 ]]; then
  echo "FAIL: a request was never answered (lost-request bug, or both not approved in time)"
  echo "Restart the shell (omarchy-restart-shell) before anything else authenticates."
  exit 1
else
  echo "INCONCLUSIVE: a request was denied or cancelled, not lost"
  exit 2
fi
