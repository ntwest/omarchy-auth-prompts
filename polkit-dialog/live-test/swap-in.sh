#!/bin/bash
# Swap the security key polkit dialog into the running Omarchy shell as the plugin clone ntw.polkit,
# with temporary state logging, for the M1 live test (../../docs/_archive/plans/dialog-live-test.md). Rootless,
# except for the optional pam_u2f diagnosis step at the end, which is a separate pkexec.
#
#   swap-in.sh --dry-run                 check preconditions and print the steps, change nothing
#   swap-in.sh [--allow-stuck-helpers]   do it
#   swap-in.sh --update                  clone already swapped in: copy the current dialog files over
#                                        it again, re-instrument, restart the shell, verify
#   swap-in.sh --update --no-instrument  the same without the [fido-test] logging, to keep the dialog
#                                        in daily use after testing
#   swap-in.sh ... --no-pam-logging      skip the pam_u2f diagnosis check (see below)
#
# The dialog can only show a key once pam_u2f speaks, so when it silently falls through to the
# password field nothing records why -- unless pam_u2f `debug` is on. That belongs with the dialog,
# so this script checks it and offers to install it; it is the only step needing root, and it is
# a separate pkexec the user can decline.
#
# Between the clone and the shell restart no polkit agent is registered, so those steps run back to
# back. If anything fails after the clone, run rollback.sh.
set -euo pipefail
# shellcheck source=SCRIPTDIR/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

dry_run=0
allow_helpers=0
pam_logging=1
update=0
instrument=1
for arg in "$@"; do
  case $arg in
  --dry-run) dry_run=1 ;;
  --update) update=1 ;;
  --no-instrument) instrument=0 ;;
  --allow-stuck-helpers) allow_helpers=1 ;;
  --no-pam-logging) pam_logging=0 ;;
  *) fail "unknown option: $arg" ;;
  esac
done

run() {
  if ((dry_run)); then
    printf '   would run:'
    printf ' %q' "$@"
    echo
  else
    "$@"
  fi
}

say "Preconditions"
pids=$(pending_pkexec)
[[ -z $pids ]] || fail "pkexec is running (PID $pids): a request is pending. Pause the other session."
stuck=$(activating_helpers)
if [[ -n $stuck ]]; then
  ((allow_helpers)) || fail "polkit helper stuck activating: $stuck (stop it, or pass --allow-stuck-helpers)"
  echo "   allowed stuck helper: $stuck"
fi
if omarchy-hyprland-session-locked; then fail "the session is locked"; fi

if ((update)); then
  [[ -d $clone_dir ]] || fail "$clone_dir does not exist; run swap-in.sh without --update"
  list_plugins | jq -e '.[] | select(.id == "ntw.polkit" and .enabled == true)' >/dev/null ||
    fail "ntw.polkit is not enabled"
  (cd "$dialog_dir" && node test-model.js)
  say "Update the clone and restart the shell"
  run cp "$dialog_dir/PolkitAgent.qml" "$dialog_dir/PolkitModel.js" "$dialog_dir/security-key-status.py" "$dialog_dir/pam-u2f-trace.py" "$clone_dir/"
  if ((instrument)); then run python3 "$here/instrument.py" "$clone_dir/PolkitAgent.qml"; fi
  run omarchy restart shell
  ((dry_run)) && {
    say "Dry run done; nothing changed"
    exit 0
  }
  skip_to_verify=1
fi

if ((! ${skip_to_verify:-0})); then
  [[ ! -e $clone_dir ]] || fail "$clone_dir already exists"
  [[ ! -e $user_toml ]] || fail "$user_toml already exists; the test writes its own"
  plugins=$(list_plugins) || fail "the Omarchy shell is not answering"
  jq -e '.[] | select(.id == "omarchy.polkit" and .enabled == true)' <<<"$plugins" >/dev/null ||
    fail "the built-in omarchy.polkit is not enabled"
  if jq -e 'any(.[]; .id == "ntw.polkit")' <<<"$plugins" >/dev/null; then fail "the shell already knows ntw.polkit"; fi
  for f in PolkitAgent.qml PolkitModel.js security-key-status.py test-model.js; do
    [[ -f $dialog_dir/$f ]] || fail "missing $dialog_dir/$f"
  done
  (cd "$dialog_dir" && node test-model.js)
  echo "   ok"

  stamp=$(date +%Y%m%dT%H%M%S)
  baseline="$state_root/$stamp"
  say "Baseline: $baseline"
  if ((dry_run)); then
    echo "   would save shell.json, the plugin list, helper units and idle status"
  else
    mkdir -p "$baseline"
    cp "$shell_json" "$baseline/shell.json"
    printf '%s\n' "$plugins" >"$baseline/listPlugins.json"
    systemctl list-units 'polkit-agent-helper@*' --all --no-legend --plain >"$baseline/helpers.txt" || true
    omarchy toggle idle status >"$baseline/idle-status.json"
    ln -sfn "$baseline" "$state_root/latest"
  fi

  say "Keep the screen awake during the test"
  run omarchy toggle idle stay-awake

  say "Write $user_toml (security-key-hint = none)"
  if ((dry_run)); then
    echo "   would write [polkit] security-key-hint = none"
  else
    printf '[polkit]\nsecurity-key-hint = none\n' >"$user_toml"
    sha256sum "$user_toml" | cut -d' ' -f1 >"$baseline/shell.toml.sha256"
  fi

  say "Clone, overlay, instrument, restart the shell (back to back)"
  ((dry_run)) || trap 'echo "swap-in.sh failed after the clone: run $here/rollback.sh" >&2' ERR
  run omarchy plugin clone omarchy.polkit
  run cp "$dialog_dir/PolkitAgent.qml" "$dialog_dir/PolkitModel.js" "$dialog_dir/security-key-status.py" "$dialog_dir/pam-u2f-trace.py" "$clone_dir/"
  run python3 "$here/instrument.py" "$clone_dir/PolkitAgent.qml"
  run omarchy restart shell

  if ((dry_run)); then
    say "Dry run done; nothing changed"
    exit 0
  fi
fi

say "Verify"
# The restarted shell answers IPC before its plugin registry has loaded, so poll.
clone_ok=0
for _ in $(seq 1 50); do
  plugins=$(list_plugins 2>/dev/null || true)
  if jq -e '(.[] | select(.id == "ntw.polkit" and .enabled == true and .clonedFrom == "omarchy.polkit")) and
            (.[] | select(.id == "omarchy.polkit" and .enabled == false))' <<<"$plugins" >/dev/null 2>&1; then
    clone_ok=1
    break
  fi
  sleep 0.1
done
((clone_ok)) || fail "ntw.polkit is not the enabled clone, or the built-in is still enabled; run rollback.sh"
pid=$(shell_pid)
[[ -n $pid ]] || fail "no Omarchy shell process found; run rollback.sh --shell-down"
baseline=${baseline:-$(readlink -f "$state_root/latest")}
echo "$pid" >"$baseline/shell.pid"
registered=0
for _ in $(seq 1 50); do
  log=$(qs log --no-color --pid "$pid" 2>/dev/null || true)
  if grep -q 'service plugin load failed' <<<"$log"; then
    grep 'service plugin load failed' <<<"$log" >&2
    fail "the dialog failed to load; run rollback.sh"
  fi
  if grep -q 'omarchy polkit agent registered' <<<"$log"; then
    registered=1
    break
  fi
  sleep 0.1
done
((registered)) || fail "no 'omarchy polkit agent registered' line from shell PID $pid; run rollback.sh"
trap - ERR
say "Swapped in: ntw.polkit is the polkit agent (shell PID $pid). Start watch.sh next."

# --- pam_u2f diagnosis ------------------------------------------------------
# Without `debug` on the pam_u2f line, a key check that fails before it asks for a touch leaves no
# trace at all: the dialog shows the password field and nothing anywhere says why. Six journal
# lines per authentication, with credential material filtered out, is cheap enough to leave on.
if ((pam_logging)); then
  if grep -q 'pam_u2f.*\bdebug\b' /etc/pam.d/polkit-1 2>/dev/null &&
    [[ -f /etc/systemd/system/polkit-agent-helper@.service.d/pam-u2f-log-filter.conf ]]; then
    say "pam_u2f diagnosis already installed"
  else
    say "pam_u2f diagnosis is not installed"
    echo "   Without it, a silent key failure cannot be diagnosed after the fact."
    echo "   It needs root, so it is a separate step. A password dialog will appear."
    # `read` returns 1 on EOF, and under `set -e` that would exit the script -- after a fully
    # successful swap-in, making a caller think it failed. A pipe that never closes would block
    # for ever. So only prompt on a terminal, and treat anything else as "no".
    if [[ -t 0 ]] && read -rp "   Install it now? [Y/n] " reply; then :; else reply=n; fi
    if [[ ${reply:-y} =~ ^[Yy]([Ee][Ss])?$ ]]; then
      pkexec bash "$dialog_dir/install-pam-u2f-logging.sh"
    else
      echo "   Skipped. Later:"
      echo "     pkexec bash $dialog_dir/install-pam-u2f-logging.sh"
    fi
  fi
  echo "   Read it with: $clone_dir/pam-u2f-trace.py --all"
fi
