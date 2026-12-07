#!/bin/bash
# Repeat T8b on Omarchy's STOCK polkit dialog: does a key touch at the lock screen approve a hidden
# request? Run end to end, no root. The user is cued by notifications, never by chat.
#
#   stock-lock-test.sh            switch to omarchy.polkit, lock, request, record, switch back to ntw.polkit
#   stock-lock-test.sh --dry-run  check preconditions only
#
# Needs exactly one registered key plugged in (pam_u2f waits about 29 s per key). The request is
# `pkexec /usr/bin/true stockT8b`, which is harmless. Results go to $state_root/stock-<time>/.
set -uo pipefail
# shellcheck source=SCRIPTDIR/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

label=stockT8b
dry_run=0
[[ ${1:-} == --dry-run ]] && dry_run=1

run_dir="$state_root/stock-$(date +%Y%m%dT%H%M%S)"
cue() {
  notify-send --urgency=critical --app-name="Stock dialog test" "$1" "${2:-}"
  echo "[cue] $(now) $1 ${2:-}"
}
log() { echo "[test] $(now) $*" | tee -a "$run_dir/test.log"; }
plugin_enabled() { list_plugins | jq -e --arg id "$1" 'any(.[]; .id == $id and .enabled == true)' >/dev/null; }

wait_registered() { # since=ISO time; waits for the shell to log its polkit agent
  local since=$1
  for _ in $(seq 1 60); do
    if journalctl --since "$since" -o cat --no-pager 2>/dev/null | grep -q 'polkit agent registered'; then return 0; fi
    sleep 0.5
  done
  return 1
}

# ---- preconditions
[[ -z $(pending_pkexec) ]] || fail "pkexec already running: $(pending_pkexec)"
[[ -z $(activating_helpers) ]] || fail "a polkit helper is stuck activating: $(activating_helpers)"
omarchy-hyprland-session-locked && fail "the session is locked"
keys=$(ykman list --serials 2>/dev/null | grep -c .)
[[ $keys == 1 ]] || fail "plug in exactly one registered key (found $keys)"
plugin_enabled ntw.polkit || fail "ntw.polkit is not the enabled dialog; nothing to switch back to"
plugin_enabled omarchy.polkit && fail "omarchy.polkit is already enabled"
echo "preconditions ok: one key ($(ykman list --serials)), ntw.polkit enabled, unlocked, no pending requests"
((dry_run)) && exit 0

mkdir -p "$run_dir"
cp "$shell_json" "$run_dir/shell.json.before"
keys_filter='{plugins, disabledPlugins, cloneSourceRestores}'

restored=0
restore_clone() {
  ((restored)) && return
  restored=1
  [[ -n ${pk_pid:-} ]] && kill "$pk_pid" 2>/dev/null
  [[ -n ${lock_watch:-} ]] && kill "$lock_watch" 2>/dev/null
  log "switch back to ntw.polkit"
  local since
  since=$(date '+%F %T')
  omarchy plugin enable ntw.polkit >>"$run_dir/test.log" 2>&1
  omarchy restart shell >>"$run_dir/test.log" 2>&1
  if wait_registered "$since" && plugin_enabled ntw.polkit && ! plugin_enabled omarchy.polkit &&
    [[ $(jq -S "$keys_filter" "$shell_json") == "$(jq -S "$keys_filter" "$run_dir/shell.json.before")" ]]; then
    log "restored: ntw.polkit enabled, agent registered, shell.json plugin keys match"
  else
    log "RESTORE CHECK FAILED: see rollback.sh and the plan's Recovery section"
    cue "Stock dialog test: restore check failed" "Your dialog may not be active. Tell Claude."
  fi
}
trap restore_clone EXIT
trap 'exit 130' INT TERM

# ---- switch to the stock dialog
cue "Stock dialog test starts in 30 s" "The screen will lock by itself. When the key blinks, touch it once at the lock screen. Wait 5 s, then unlock."
sleep 30
log "switch to omarchy.polkit"
since=$(date '+%F %T')
omarchy plugin enable omarchy.polkit >>"$run_dir/test.log" 2>&1
omarchy restart shell >>"$run_dir/test.log" 2>&1
wait_registered "$since" || {
  log "stock agent did not register"
  exit 1
}
if ! plugin_enabled omarchy.polkit || plugin_enabled ntw.polkit; then
  log "plugin state wrong after switch"
  exit 1
fi
log "stock omarchy.polkit enabled and registered"
t_begin=$(date '+%F %T')

# ---- lock-state watcher
(
  prev=""
  while :; do
    if omarchy-hyprland-session-locked; then cur=locked; else cur=unlocked; fi
    [[ $cur != "$prev" ]] && echo "[lock] $(now) $cur" >>"$run_dir/lock.log"
    prev=$cur
    sleep 0.1
  done
) &
lock_watch=$!

cue "Locking now" "Touch the key once when it blinks. Wait 5 s, then unlock."
sleep 3
log "lock"
omarchy system lock >>"$run_dir/test.log" 2>&1
for _ in $(seq 1 100); do
  omarchy-hyprland-session-locked && break
  sleep 0.1
done
omarchy-hyprland-session-locked || {
  log "session did not lock"
  exit 1
}
log "locked"
sleep 2

log "request: pkexec /usr/bin/true $label"
pkexec /usr/bin/true "$label" &
pk_pid=$!

# Wait for the request to finish, or for the unlock (then give it 3 s), at most 5 minutes.
deadline=$((SECONDS + 300))
unlocked_at=""
while kill -0 "$pk_pid" 2>/dev/null && ((SECONDS < deadline)); do
  if [[ -z $unlocked_at ]] && ! omarchy-hyprland-session-locked; then
    unlocked_at=$SECONDS
    log "unlocked while the request was still pending"
  fi
  [[ -n $unlocked_at ]] && ((SECONDS - unlocked_at >= 3)) && break
  sleep 0.1
done
if kill -0 "$pk_pid" 2>/dev/null; then
  log "request still pending; cancelling it"
  kill "$pk_pid" 2>/dev/null
fi
wait "$pk_pid"
rc=$?
pk_pid=""
log "pkexec exit=$rc (0 authorized, 126 dismissed, 127 not authorized, 143 cancelled by the test)"

# Wait for the unlock if the request finished first.
while omarchy-hyprland-session-locked && ((SECONDS < deadline)); do sleep 0.2; done
sleep 1
kill "$lock_watch" 2>/dev/null
lock_watch=""

journalctl --since "$t_begin" -o short-iso-precise --no-pager 2>/dev/null |
  grep -E 'pkexec|polkit|pam_u2f|No session for cookie' >"$run_dir/journal.log"

executed=$(grep -m1 "COMMAND=/usr/bin/true $label" "$run_dir/journal.log" | awk '{print $1}')
unlock_line=$(awk '$3 == "locked" {seen = 1} seen && $3 == "unlocked" {print $2; exit}' "$run_dir/lock.log")
{
  echo "label=$label exit=$rc"
  echo "locks:"
  sed 's/^/  /' "$run_dir/lock.log"
  echo "executed_as_root=${executed:-no}"
  echo "unlocked=${unlock_line:-unknown}"
} >"$run_dir/result.txt"
tee -a "$run_dir/test.log" <"$run_dir/result.txt"

restore_clone
if [[ -n $executed ]]; then
  cue "Stock dialog test done" "The command ran as root (exit $rc). Claude will compare it with the unlock time. Your dialog is back."
else
  cue "Stock dialog test done" "The command did not run (exit $rc). Your dialog is back."
fi
echo "results: $run_dir"
