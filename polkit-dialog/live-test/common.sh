# Shared by the live-test scripts. Source it; do not run it.
# shellcheck shell=bash disable=SC2034  # variables are used by the scripts that source this

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
dialog_dir=$(dirname "$here")
clone_dir="$HOME/.config/omarchy/plugins/ntw.polkit"
user_toml="$HOME/.config/omarchy/shell.toml"
shell_json="$HOME/.config/omarchy/shell.json"
state_root="${FIDO_TEST_STATE:-$HOME/.local/state/fido-dialog-test}"
shell_path=/usr/share/omarchy/shell

say() { echo "== $*"; }
fail() {
  echo "${0##*/}: $*" >&2
  exit 1
}
now() { date +%FT%T.%3N; }

# The Omarchy shell's quickshell process (the PID changes on every shell restart).
shell_pid() {
  pgrep -a -x quickshell | awk -v p="$shell_path" '$0 ~ ("-p " p "$") {pid=$1} END {print pid}'
}

pending_pkexec() { pgrep -x pkexec | tr '\n' ' ' || true; }

activating_helpers() {
  systemctl list-units 'polkit-agent-helper@*' --all --no-legend --plain 2>/dev/null |
    awk '$3 == "activating" {print $1}'
}

list_plugins() { omarchy-shell shell listPlugins; }
