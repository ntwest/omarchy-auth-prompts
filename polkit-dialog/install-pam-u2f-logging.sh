#!/bin/bash
# Keep pam_u2f diagnosis on long-term without filling the journal or logging credential material.
#
# pam_u2f has no verbosity levels, and `debug` is worse than it first appears: as well as its own
# ~32 lines, it sets FIDO_DEBUG, so libfido2 dumps every USB HID frame to and from the key. One
# authentication produces 264 lines from polkit-agent-helper@.service, 191 of them hex dumps --
# and those frames carry the credential ID in hex, the same value the pam_u2f-formatted
# "KeyHandle" lines carry in base64. Filtering only the readable lines leaves the secret in the
# journal in another encoding; that mistake was made and caught on 2026-09-20.
#
# debug_file= is not the answer either: polkit-agent-helper@.service runs ProtectSystem=strict with
# no ReadWritePaths, so pam_u2f cannot create or write a file and silently falls back to stderr,
# which that unit sends to the journal anyway. Relaxing that sandbox to hold a diagnostic log is
# the wrong trade.
#
# So filter at journald, with LogFilterPatterns on the helper unit (systemd >= 253; this tower runs
# 261) -- as an ALLOW-list. A deny-list was tried first and failed: see the drop-in below. The
# objection to an allow-list (that it would drop the pkexec audit line and pam_unix records) is
# answered by allowing those explicitly.
#
# systemd fails OPEN on a malformed pattern -- it warns, drops that pattern, keeps the rest and
# loads the unit (verified 2026-09-20 against unclosed groups, bad character classes and stray
# quantifiers). So a filter typo cannot break authentication; it can only fail to filter.
#
# Run with pkexec. --uninstall removes the filter and the debug option.
set -euo pipefail

pam=/etc/pam.d/polkit-1
dropin_dir=/etc/systemd/system/polkit-agent-helper@.service.d
dropin=$dropin_dir/pam-u2f-log-filter.conf
stamp=$(date +%Y%m%d-%H%M%S)

grep -q 'pam_u2f\.so' "$pam" || {
  echo "no pam_u2f line in $pam -- nothing to do" >&2
  exit 1
}

# Remove debug options from the pam_u2f line only, longest option first so that the ` debug`
# prefix inside ` debug_file=` can never be stripped on its own (which would leave `_file=...`
# glued to the previous token, and could destroy the module name).
strip_debug() {
  sed -i -E '/pam_u2f\.so/ s/[[:space:]]+debug_file=[^[:space:]]*//g' "$pam"
  sed -i -E '/pam_u2f\.so/ s/[[:space:]]+debug([[:space:]]|$)/\1/g' "$pam"
}

if [[ ${1:-} == --uninstall ]]; then
  rm -f "$dropin"
  rmdir --ignore-fail-on-non-empty "$dropin_dir" 2>/dev/null || true
  # Deterministic, not history-directed: every backup taken after the first install already has
  # debug in it, so "restore the newest backup" would reinstate exactly what we are removing --
  # and with the filter now gone, that is the worst possible state.
  strip_debug
  systemctl daemon-reload
  echo "removed the filter and the debug option:"
  grep pam_u2f "$pam" | sed 's/^/  /'
  # Tidy anything the earlier file-sink attempt left behind.
  systemctl disable --now pam-u2f-digest.timer 2>/dev/null || true
  rm -f /etc/systemd/system/pam-u2f-digest.{service,timer}
  systemctl daemon-reload
  exit 0
fi

echo "== PAM: debug on, default sink (stderr -> journal, per the unit)"
if grep -qE 'pam_u2f\.so.*[[:space:]]debug([[:space:]]|$)' "$pam"; then
  echo "  already on, leaving the line alone (no backup taken: it would snapshot the debugged file)"
else
  cp -a "$pam" "$pam.bak-$stamp"
  echo "  backup: $pam.bak-$stamp"
  strip_debug
  sed -i -E '/pam_u2f\.so/ s/(pam_u2f\.so)/\1 debug/' "$pam"
fi
grep pam_u2f "$pam" | sed 's/^/  /'

echo "== stale state from the earlier file-sink attempt"
# The install path must clean this too, not just --uninstall: the timer below was left firing
# every five minutes as root against a tool that no longer has a --digest flag.
systemctl disable --now pam-u2f-digest.timer 2>/dev/null || true
rm -f /etc/systemd/system/pam-u2f-digest.{service,timer} /usr/local/bin/pam-u2f-trace
rm -rf /var/log/pam-u2f
systemctl daemon-reload
echo "  removed pam-u2f-digest units, /usr/local/bin/pam-u2f-trace, /var/log/pam-u2f"

echo "== journald filter on polkit-agent-helper@.service"
install -d -m 0755 "$dropin_dir"
cat >"$dropin" <<'EOF'
# ALLOW-list. A deny-list was tried first and was the wrong shape: `debug` on the PAM line also
# sets FIDO_DEBUG, so libfido2 hexdumps every CTAP frame, and those frames carry the credential ID
# in hex -- 36 contiguous copies of it per authentication. The deny-list removed the *labelled*
# base64 line (which pam_u2f truncates to 68 chars) and left the complete value in hex eight lines
# below. Chasing a third-party library's debug format with deny patterns is unmaintainable, and
# the threat here is "a message nobody anticipated contains a secret" -- a class a deny-list fails
# open on. So: log nothing unless it is on this list.
#
# Patterns with no ~ are allow; a message must match at least one and no deny pattern.
# systemd never filters its own messages ABOUT the unit, so Starting/Finished/Deactivated survive.
[Service]

# --- what a verdict is computed from (mirrors MARKERS in pam-u2f-trace.py) ---------------------
LogFilterPatterns=Using authentication file
LogFilterPatterns=Found [0-9]+ device\(s\) for user
LogFilterPatterns=Authenticator path:
LogFilterPatterns=Found key in authenticator
LogFilterPatterns=done\. \[

# --- anything pam_u2f considers wrong ----------------------------------------------------------
LogFilterPatterns=debug\(pam_u2f\): .*(Unable|Failed|Cannot|Malformed|Unknown|Unsupported|Invalid|Missing|Could not|No such)
LogFilterPatterns=warning\(pam_u2f\)

# --- audit records from this unit that must never be lost --------------------------------------
LogFilterPatterns=pam_unix\(
LogFilterPatterns=pam_faillock\(
LogFilterPatterns=polkit-agent-helper
LogFilterPatterns=Executing command

# --- deny takes precedence over allow: one known-harmless line that fires every time ------------
# pam_u2f announces a touch through a FIFO at /var/run/user/0/pam-u2f-authpending that nothing
# creates, so this ENOENTs on every single authentication. It is not a fault.
LogFilterPatterns=~Unable to emit '.*' notification
EOF
echo "  $(grep -c '^LogFilterPatterns' "$dropin") patterns ($(grep -c '^LogFilterPatterns=~' "$dropin") deny)"
systemctl daemon-reload

echo
echo "Done. Authenticate once, then check BOTH of these:"
echo "  # total lines the helper logged, all sources -- not just debug(pam_u2f)"
echo "  journalctl -u 'polkit-agent-helper@*' --since '-2 min' | wc -l"
echo "  # credential ID present in any encoding? must be 0"
echo "  journalctl -u 'polkit-agent-helper@*' --since '-2 min' | grep -cE 'KeyHandle|publicKey|^[0-9]{4}: '"
echo "  ~/.config/omarchy/plugins/ntw.polkit/pam-u2f-trace.py --all"
