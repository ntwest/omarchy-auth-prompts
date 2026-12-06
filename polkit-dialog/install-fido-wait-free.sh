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
  # Uninstall runs when something has already gone wrong, so it gets the same care as install:
  # a backup, a non-destructive write, and a post-condition. A blind `sed -i` on a file whose
  # only content was this line would leave it 0 bytes -- and an empty /etc/pam.d/polkit-1 falls
  # back to /etc/pam.d/other, which is pam_deny: a total polkit lockout.
  cp -a "$pam" "$pam.bak-$stamp"
  sed '\|pam_exec\.so quiet /usr/local/bin/fido-wait-free|d' "$pam" >"$pam.new"
  if [[ ! -s $pam.new ]] || ! grep -q 'pam_unix\.so' "$pam.new"; then
    rm -f "$pam.new"
    echo "refusing: result would not be a usable PAM stack" >&2
    exit 1
  fi
  chmod --reference="$pam" "$pam.new"
  mv "$pam.new" "$pam"
  rm -f "$bin" /usr/local/bin/fido_locks.py
  echo "removed (backup: $pam.bak-$stamp):"
  sed 's/^/  /' "$pam"
  exit 0
fi

[[ -f /usr/lib/security/pam_exec.so ]] || {
  echo "pam_exec.so not found" >&2
  exit 1
}
grep -q 'pam_u2f\.so' "$pam" || {
  echo "no pam_u2f line in $pam" >&2
  exit 1
}

install -m 0755 "$here/fido-wait-free.py" "$bin"
install -m 0644 "$here/fido_locks.py" /usr/local/bin/fido_locks.py

if grep -q 'fido-wait-free' "$pam"; then
  echo "already installed"
else
  cp -a "$pam" "$pam.bak-$stamp"
  echo "  backup: $pam.bak-$stamp"
  # Insert immediately before the pam_u2f line, so the wait happens first.
  # Anchored to a live auth line: an unanchored match on a *commented* pam_u2f further down the
  # file inserted the wait line after pam_unix, where it does nothing, while reporting success.
  awk -v line="$line" '/^[[:space:]]*auth[[:space:]].*pam_u2f\.so/ && !done { print line; done=1 } { print }' "$pam" >"$pam.new"
  # Sanity: the new file must have every original line plus exactly one more.
  # grep -c '' counts a final unterminated line, which wc -l does not.
  before=$(grep -c '' "$pam")
  after=$(grep -c '' "$pam.new")
  if ((after != before + 1)); then
    rm -f "$pam.new"
    echo "line count sanity check failed ($before -> $after); not installing" >&2
    exit 1
  fi
  if ! grep -q 'pam_u2f\.so' "$pam.new" || ! grep -q 'pam_unix\.so' "$pam.new"; then
    rm -f "$pam.new"
    echo "refusing: result lost a required module" >&2
    exit 1
  fi
  chmod --reference="$pam" "$pam.new"
  mv "$pam.new" "$pam"
fi
echo "  $pam now:"
sed 's/^/    /' "$pam"
