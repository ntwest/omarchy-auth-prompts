#!/bin/bash
# Follow the live test with timestamps until stopped: the dialog's [fido-test] state lines, the
# dialog layer opening and closing, and polkit/pkexec/pam_u2f lines, all from the journal (the shell
# logs there as omarchy-shell, so shell restarts need no special handling).
# Written to stdout and to <baseline>/watch.log.
#
# An earlier version followed `qs log --follow`, which aborted (SIGABRT) after about an hour on
# 2026-09-16 and raised a "Process crashed: quickshell" notification.
set -uo pipefail
# shellcheck source=SCRIPTDIR/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

baseline=$(readlink -f "$state_root/latest" 2>/dev/null || true)
[[ -n $baseline && -d $baseline ]] || fail "no baseline; run swap-in.sh first"
out="$baseline/watch.log"

follow_layer() {
  local prev="" cur
  while :; do
    cur=$(hyprctl layers -j 2>/dev/null |
      jq '[.. | objects | select(.namespace? == "omarchy-polkit")] | length' 2>/dev/null || echo "?")
    if [[ $cur != "$prev" ]]; then
      echo "[layer] $(now) omarchy-polkit surfaces=$cur"
      prev=$cur
    fi
    sleep 0.1
  done
}

follow_journal() {
  journalctl -f -n 0 -o short-iso-precise 2>/dev/null |
    grep --line-buffered -E '\[fido-test\]|polkit|pkexec|pam_u2f|plugin load failed'
}

# Reset the trap before signalling the group: `kill 0` also reaches this shell, and a trap that
# re-runs itself recurses until bash crashes. The pipeline runs in the background because bash only
# runs traps between foreground commands, so a foreground pipeline would never let Ctrl+C through.
cleanup() {
  trap - INT TERM EXIT
  kill 0 2>/dev/null
}
trap cleanup INT TERM EXIT
{
  follow_layer &
  follow_journal &
  wait
} | tee -a "$out" &
wait
