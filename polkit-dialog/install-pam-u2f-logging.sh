#!/bin/bash
# Keep pam_u2f diagnosis on long-term, at about six journal lines per authentication.
#
# pam_u2f has no verbosity levels: `debug` is all or nothing, ~32 lines per attempt, and five of
# them carry credential handles and public keys. Those are not secrets -- /etc/fido2/fido2 holds
# the same values and is world-readable -- but they do not belong in the journal indefinitely.
#
# Redirecting with debug_file= does not work here: polkit-agent-helper@.service runs with
# ProtectSystem=strict and no ReadWritePaths, so pam_u2f cannot create or write a log file and
# silently falls back to its default stderr, which the unit sends to the journal. Relaxing that
# sandbox to allow a write path is the wrong trade for a diagnostic.
#
# So filter at journald instead, with LogFilterPatterns on the helper unit (systemd >= 253).
# Deny-list, not allow-list, on purpose: an allow-list would also drop pam_unix authentication
# failures logged by the same unit, which are worth keeping.
#
# Run with pkexec. --uninstall removes the filter and the debug option.
set -euo pipefail

pam=/etc/pam.d/polkit-1
dropin_dir=/etc/systemd/system/polkit-agent-helper@.service.d
dropin=$dropin_dir/pam-u2f-log-filter.conf
stamp=$(date +%Y%m%d-%H%M%S)

if [[ ${1:-} == --uninstall ]]; then
  rm -f "$dropin"
  rmdir --ignore-fail-on-non-empty "$dropin_dir" 2>/dev/null || true
  systemctl daemon-reload
  newest=$(ls -1t "$pam".bak-* 2>/dev/null | head -1 || true)
  if [[ -n $newest ]]; then
    cp -a "$newest" "$pam"; echo "restored $pam from $newest"
  else
    sed -i -E 's| debug( debug_file=[^ ]*)?||g' "$pam"; echo "removed debug from $pam"
  fi
  # Tidy anything the earlier file-based attempt left behind.
  systemctl disable --now pam-u2f-digest.timer 2>/dev/null || true
  rm -f /etc/systemd/system/pam-u2f-digest.{service,timer}
  systemctl daemon-reload
  grep pam_u2f "$pam"
  exit 0
fi

echo "== PAM: debug on, default sink (stderr -> journal, per the unit)"
cp -a "$pam" "$pam.bak-$stamp"
echo "  backup: $pam.bak-$stamp"
sed -i -E 's| debug( debug_file=[^ ]*)?||g' "$pam"
sed -i -E 's|(pam_u2f\.so .*cue)|\1 debug|' "$pam"
grep pam_u2f "$pam" | sed 's/^/  /'

echo "== journald filter on polkit-agent-helper@.service"
install -d -m 0755 "$dropin_dir"
cat > "$dropin" <<'EOF'
# Cut pam_u2f's debug output down to what diagnoses an authentication, and keep credential
# material out of the journal. Patterns starting with ~ are denied; anything not matched is
# still logged, so pam_unix failures and unexpected messages survive.
#
# Kept per attempt: "Using authentication file", "Found N device(s)", "Authenticator path",
# "Found key in authenticator", any "Unable to ...", and "done. [result]".
[Service]
# Credential material.
LogFilterPatterns=~KeyHandle for device
LogFilterPatterns=~publicKey for device
LogFilterPatterns=~Key handle:
LogFilterPatterns=~COSE type for device
LogFilterPatterns=~Attributes for device
# Configuration dump: every cfg_init line.
LogFilterPatterns=~\(cfg_init\):
# Start-up chatter with no diagnostic value.
LogFilterPatterns=~(Origin|Appid) not specified
LogFilterPatterns=~Maximum number of devices not set
LogFilterPatterns=~Requesting authentication for user
LogFilterPatterns=~(Found user|Home directory for)
LogFilterPatterns=~(Matched user|Read [0-9]+ bytes)
LogFilterPatterns=~Device max index
LogFilterPatterns=~Attempting authentication with device
LogFilterPatterns=~Working with [0-9]+ authenticator
LogFilterPatterns=~Checking whether key exists
LogFilterPatterns=~Touch request notifications will be emitted
EOF
sed 's/^/  /' "$dropin" | grep LogFilterPatterns | head -4
echo "  ... $(grep -c LogFilterPatterns "$dropin") patterns"
systemctl daemon-reload

echo
echo "Done. Authenticate once, then count what survived:"
echo "  journalctl --since '-2 min' | grep -c 'debug(pam_u2f)'"
echo "  ~/machine-configuration-omarchy-tower/yubikey/polkit-dialog/pam-u2f-trace.py --all"
