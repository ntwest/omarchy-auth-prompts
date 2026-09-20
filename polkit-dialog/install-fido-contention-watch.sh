#!/bin/bash
# Install the FIDO contention watcher as a root service.
#
# Root, so that opens by the polkit helper (pam_u2f) are visible: an overlap *with pam_u2f* is the
# failure condition worth catching, and another user's /proc fd links are unreadable. Logging only
# -- it never touches the key, and it opens nothing. Detection is event-counted from inotify, so
# it catches the microsecond opens that polling cannot.
#
# Run with pkexec. --uninstall removes it.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
bin=/usr/local/bin/fido-contention-watch
unit=/etc/systemd/system/fido-contention-watch.service

if [[ ${1:-} == --uninstall ]]; then
  systemctl disable --now fido-contention-watch.service 2>/dev/null || true
  rm -f "$unit" "$bin"
  systemctl daemon-reload
  echo "removed"
  exit 0
fi

command -v inotifywait >/dev/null || { echo "needs inotify-tools" >&2; exit 1; }
install -m 0755 "$here/fido-contention-watch.py" "$bin"

cat > "$unit" <<'UNIT'
[Unit]
Description=Warn when two programs hold the FIDO security key open at once
Documentation=file:///home/ntw/machine-configuration-omarchy-tower/yubikey/plans/device-contention.md

[Service]
Type=simple
ExecStart=/usr/local/bin/fido-contention-watch --quiet-opens
Restart=always
RestartSec=5
# Read-only diagnostic. It must keep full /proc visibility to attribute opens, so ProtectProc and
# PrivateUsers are deliberately NOT set; everything else is locked down.
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
CapabilityBoundingSet=
UMask=0077

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now fido-contention-watch.service
sleep 1
systemctl --no-pager --lines=5 status fido-contention-watch.service | sed 's/^/  /'
echo
echo "Read it with:  journalctl -u fido-contention-watch -f"
