#!/usr/bin/env bash
# Bounded execution evidence only; this never attests full inbox acceptance.
set -euo pipefail
umask 077

inbox_probe_require_guest() {
	local other_interfaces
	[[ $(id -u) == 0 ]] &&
		[[ $(cat /etc/omarchy-privilege-lab-guest) == omarchy-privilege-lab-v1 ]] &&
		[[ $(cat /sys/class/dmi/id/product_name) == PrivilegeLab ]] &&
		[[ $(cat /sys/class/dmi/id/product_serial) == omarchy-privilege-lab-v1 ]] &&
		test -f /var/lib/omarchy-privilege-lab-prepared &&
		test ! -e /sys/bus/usb/devices/usb1 || return 69
	other_interfaces=$(find /sys/class/net -mindepth 1 -maxdepth 1 ! -name lo -print -quit) || return 69
	[[ -z $other_interfaces ]] || return 69
}

inbox_probe_guest_main() {
	local seed=/run/omarchy-privilege-lab-inbox-probe status name
	inbox_probe_require_guest
	install --directory --mode 0700 "$seed"
	mount --read-only /dev/sr0 "$seed"
	(cd -- "$seed" && sha256sum --check --status direct-queued-seed.sha256)
	cmp -- "$0" "$seed/direct-queued-guest.sh"
	for name in privilege_seat_inbox_process_supervisor_test privilege_seat_inbox_controller_runtime_test; do
		timeout 30 "$seed/$name"
		printf 'OMARCHY_INBOX_PROBE test=%s status=0\n' "$name"
	done
	# An unconfigured guest must not accidentally gain a functioning authority service.
	test ! -e /etc/omarchy-privilege/root-policy-v1.json
	for name in privilege-seat-service privilege-seat-inbox-controller privilege-seat-inbox-relay; do
		status=0
		timeout 5 "$seed/$name" </dev/null || status=$?
		[[ $status == 1 ]]
		printf 'OMARCHY_INBOX_PROBE root_denial=%s status=%s\n' "$name" "$status"
	done
	for name in privilege-seat-inbox-controller privilege-seat-inbox-relay; do
		status=0
		# Copy out of the root-only seed mount so the UID1000 process can execute.
		install --mode 0755 "$seed/$name" "/run/$name"
		timeout 5 setpriv --reuid 1000 --regid 1000 --clear-groups "/run/$name" </dev/null || status=$?
		[[ $status == 1 ]]
		printf 'OMARCHY_INBOX_PROBE user_denial=%s status=%s\n' "$name" "$status"
	done
	printf 'OMARCHY_INBOX_PROBE source_commit=%s\n' "$(cat "$seed/source-commit")"
	printf 'OMARCHY_INBOX_PROBE complete=1 accepted=false\n'
}

inbox_probe_guest_finish() {
	local status=$? cleanup_status
	trap - EXIT
	if sync; then :; else
		cleanup_status=$?
		printf 'OMARCHY_INBOX_PROBE cleanup_failed=sync status=%s\n' "$cleanup_status" || :
		if ((status == 0)); then status=$cleanup_status; fi
	fi
	if ! printf 'OMARCHY_INBOX_PROBE guest_exit=%s\n' "$status"; then
		if ((status == 0)); then status=1; fi
	fi
	if systemctl poweroff; then :; else
		cleanup_status=$?
		printf 'OMARCHY_INBOX_PROBE cleanup_failed=poweroff status=%s\n' "$cleanup_status" || :
		if ((status == 0)); then status=$cleanup_status; fi
	fi
	return "$status"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
	inbox_probe_require_guest
	trap inbox_probe_guest_finish EXIT
	inbox_probe_guest_main
fi
