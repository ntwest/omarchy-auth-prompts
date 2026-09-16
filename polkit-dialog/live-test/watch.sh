#!/bin/bash
# Follow the live test with timestamps until stopped: the dialog's [fido-test] state lines, the
# dialog layer opening and closing, and polkit/pkexec/pam_u2f lines from the journal.
# Written to stdout and to <baseline>/watch.log. Follows the shell across restarts.
set -uo pipefail
# shellcheck source=SCRIPTDIR/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

baseline=$(readlink -f "$state_root/latest" 2>/dev/null || true)
[[ -n $baseline && -d $baseline ]] || fail "no baseline; run swap-in.sh first"
out="$baseline/watch.log"

follow_shell_log() {
  while :; do
    pid=$(shell_pid)
    if [[ -z $pid ]]; then sleep 0.2; continue; fi
    echo "[watch] $(now) following shell PID $pid"
    qs log --no-color --pid "$pid" --tail 1 --follow 2>/dev/null |
      grep --line-buffered -E '\[fido-test\]|polkit|plugin load failed'
    echo "[watch] $(now) shell PID $pid log ended"
    sleep 0.2
  done
}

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
    grep --line-buffered -E 'polkit|pkexec|pam_u2f'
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
  follow_shell_log &
  follow_layer &
  follow_journal &
  wait
} | tee -a "$out" &
wait
