#!/bin/bash
# Start one labelled polkit request for the live test and record its result.
#
#   case.sh T3              pkexec /usr/bin/true T3  (the dialog reads "Authorize running '/usr/bin/true T3'")
#   case.sh T7 --pkcheck    pkcheck for org.freedesktop.policykit.exec, a request not made by pkexec
#   case.sh T8 --locked-ok  allow starting while the session is locked
#
# Starts after 3 seconds so the user can look at the screen. Refuses while another pkexec is pending,
# because a touch would approve whichever request the dialog shows. pkexec exit codes: 0 authorized,
# 126 dismissed, 127 not authorized or error.
set -uo pipefail
# shellcheck source=SCRIPTDIR/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

label=${1:-}
[[ $label =~ ^[A-Za-z0-9_-]+$ ]] || fail "usage: case.sh LABEL [--pkcheck] [--locked-ok]"
shift
use_pkcheck=0
locked_ok=0
for arg in "$@"; do
  case $arg in
    --pkcheck) use_pkcheck=1 ;;
    --locked-ok) locked_ok=1 ;;
    *) fail "unknown option: $arg" ;;
  esac
done

pids=$(pending_pkexec)
[[ -z $pids ]] || fail "pkexec already running (PID $pids): another request is pending"
if (( ! locked_ok )) && omarchy-hyprland-session-locked; then fail "the session is locked"; fi

baseline=$(readlink -f "$state_root/latest" 2>/dev/null || echo "$state_root")
mkdir -p "$baseline"
helpers_before=$(activating_helpers)

echo "[case] $label: request in 3 s"
sleep 3
start=$(now)
if (( use_pkcheck )); then
  pkcheck --action-id org.freedesktop.policykit.exec --process $$ --allow-user-interaction
else
  pkexec /usr/bin/true "$label"
fi
rc=$?
end=$(now)

sleep 1
helpers_after=$(activating_helpers)
new_helpers=$(comm -13 <(sort <<<"$helpers_before") <(sort <<<"$helpers_after") | tr '\n' ' ')

line="[case] $label start=$start end=$end exit=$rc new_stuck_helpers=${new_helpers:-none}"
echo "$line"
echo "$line" >>"$baseline/cases.log"
