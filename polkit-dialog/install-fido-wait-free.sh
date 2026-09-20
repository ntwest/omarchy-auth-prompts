#!/bin/bash
# Put a bounded wait in front of pam_u2f, so the key check starts on a device nobody else is using.
#
# THIS EDITS THE AUTHENTICATION PATH. The safety properties it relies on:
#   - `auth optional` means PAM ignores the result entirely; the script cannot fail the stack.
#   - The script always exits 0, is bounded to ~2 s, and has a SIGALRM backstop.
#   - /etc/pam.d/sudo is NOT touched, so `sudo` in a terminal remains the way back.
#
# Run with pkexec. --uninstall removes the line.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
pam=/etc/pam.d/polkit-1
bin=/usr/local/bin/fido-wait-free
stamp=$(date +%Y%m%d-%H%M%S)
line='auth      optional   pam_exec.so quiet /usr/local/bin/fido-wait-free'

if [[ ${1:-} == --uninstall ]]; then
  sed -i '\|pam_exec.so quiet /usr/local/bin/fido-wait-free|d' "$pam"
  rm -f "$bin"
  echo "removed:"; grep -n . "$pam" | sed 's/^/  /'
  exit 0
fi

[[ -f /usr/lib/security/pam_exec.so ]] || { echo "pam_exec.so not found" >&2; exit 1; }
grep -q 'pam_u2f\.so' "$pam" || { echo "no pam_u2f line in $pam" >&2; exit 1; }

install -m 0755 "$here/fido-wait-free.py" "$bin"

if grep -q 'fido-wait-free' "$pam"; then
  echo "already installed"
else
  cp -a "$pam" "$pam.bak-$stamp"
  echo "  backup: $pam.bak-$stamp"
  # Insert immediately before the pam_u2f line, so the wait happens first.
  awk -v line="$line" '/pam_u2f\.so/ && !done { print line; done=1 } { print }' "$pam" > "$pam.new"
  # Sanity: the new file must have every original line plus exactly one more.
  before=$(wc -l < "$pam"); after=$(wc -l < "$pam.new")
  if (( after != before + 1 )); then
    rm -f "$pam.new"; echo "line count sanity check failed ($before -> $after); not installing" >&2; exit 1
  fi
  mv "$pam.new" "$pam"
fi
echo "  $pam now:"; sed 's/^/    /' "$pam"
