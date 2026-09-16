#!/bin/bash
# Put Omarchy's stock polkit dialog back after the live test. No root.
#
#   rollback.sh --dry-run      print the steps, change nothing
#   rollback.sh                shell answering: restart, enable the built-in, remove the clone, restart
#   rollback.sh --shell-down   shell not answering: move the clone out, restore shell.json, restart
#
# omarchy plugin remove needs a running shell (set -euo pipefail, first call is listPlugins), and
# enabling or removing a plugin swaps agents in one pass, so each change is followed by a restart.
set -euo pipefail
# shellcheck source=SCRIPTDIR/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

dry_run=0
shell_down=0
for arg in "$@"; do
  case $arg in
    --dry-run) dry_run=1 ;;
    --shell-down) shell_down=1 ;;
    *) fail "unknown option: $arg" ;;
  esac
done

run() {
  if (( dry_run )); then
    printf '   would run:'; printf ' %q' "$@"; echo
  else
    "$@"
  fi
}

baseline=$(readlink -f "$state_root/latest" 2>/dev/null || true)
[[ -n $baseline && -d $baseline ]] || fail "no baseline in $state_root/latest; nothing to roll back to"
say "Baseline: $baseline"

if (( shell_down )); then
  say "Shell down: move the clone out and restore shell.json"
  if [[ -e $clone_dir ]]; then run mv "$clone_dir" "$baseline/ntw.polkit.moved"; fi
  run cp "$shell_json" "$baseline/shell.json.before-restore"
  run cp "$baseline/shell.json" "$shell_json"
  run omarchy restart shell
else
  say "Restart the shell"
  run omarchy restart shell
  say "Enable the built-in dialog (switches the clone off)"
  run omarchy plugin enable omarchy.polkit
  if (( dry_run )) || list_plugins | jq -e 'any(.[]; .id == "ntw.polkit")' >/dev/null; then
    say "Remove the clone (kept as a hidden .ntw.polkit.bak.* folder)"
    run omarchy plugin remove ntw.polkit --yes
  fi
  say "Restart the shell"
  run omarchy restart shell
fi

say "Remove $user_toml if the test wrote it"
if [[ -f $user_toml ]]; then
  if [[ -f $baseline/shell.toml.sha256 && $(sha256sum "$user_toml" | cut -d' ' -f1) == "$(cat "$baseline/shell.toml.sha256")" ]]; then
    run rm "$user_toml"
  else
    echo "   left in place: $user_toml changed since the test wrote it"
  fi
fi

say "Restore idle"
if [[ -f $baseline/idle-status.json ]] && [[ $(jq -r .enabled "$baseline/idle-status.json") == true ]]; then
  run omarchy toggle idle allow-idle
else
  echo "   idle was off before the test; leaving it off"
fi

if (( dry_run )); then
  say "Dry run done; nothing changed"
  exit 0
fi

say "Verify"
plugins=$(list_plugins) || fail "the shell is not answering"
jq -e '.[] | select(.id == "omarchy.polkit" and .enabled == true)' <<<"$plugins" >/dev/null ||
  fail "the built-in omarchy.polkit is not enabled"
if jq -e 'any(.[]; .id == "ntw.polkit" and .enabled == true)' <<<"$plugins" >/dev/null; then
  fail "ntw.polkit is still enabled"
fi
keys='{plugins, disabledPlugins, cloneSourceRestores}'
if [[ $(jq -S "$keys" "$shell_json") != "$(jq -S "$keys" "$baseline/shell.json")" ]]; then
  echo "   shell.json plugin keys differ from the baseline:" >&2
  diff <(jq -S "$keys" "$baseline/shell.json") <(jq -S "$keys" "$shell_json") >&2 || true
  fail "check shell.json by hand"
fi
say "Stock dialog restored. Confirm with: $here/case.sh rollback"
