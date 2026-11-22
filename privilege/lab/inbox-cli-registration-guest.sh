#!/usr/bin/env bash
# Bound production registration in the isolated guest; PAP2 needs a real Wayland seat.
set -euo pipefail
umask 077

inbox_registration_require_guest() {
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

inbox_registration_main() {
	local mount=/run/omarchy-privilege-lab-direct-seed runtime=/usr/local/libexec/omarchy-privilege-lab-direct
	local plan_sha source path seat_pid ssh_pid status
	inbox_registration_require_guest
	# The serial is root-readable sysfs data. Attest only the already checked value
	# into this root-owned, non-writable record before entering UID1000.
	printf '%s\n' 'omarchy-privilege-lab-v1' >/run/omarchy-privilege-lab-inbox-serial
	chmod 0644 /run/omarchy-privilege-lab-inbox-serial
	install --directory --mode 0700 "$mount"
	mount --read-only /dev/sr0 "$mount"
	(cd -- "$mount" && sha256sum --check --status direct-queued-seed.sha256)
	cmp -- "$0" "$mount/direct-queued-guest.sh"
	# shellcheck source=/dev/null
	source "$mount/direct-queued-original-guest.sh"
	direct_require_guest
	install --directory --mode 0700 /root/omarchy-privilege-output-proof
	printf '%s\n' 'direct queued output proof' >/root/omarchy-privilege-output-proof/present
	chmod 0600 /root/omarchy-privilege-output-proof/present
	/usr/bin/python3 -B -I "$mount/direct-queued-output-fixture.py"
	ssh-keygen -A
	direct_prepare_enrollment true
	plan_sha=$(sha256sum /var/lib/omarchy-privilege/enrollment-plan.json | awk '{print $1}')
	/usr/bin/python3 -B -I /usr/libexec/omarchy-privilege/lifecycle.py initial-activate
	systemctl is-active --quiet omarchy-privilege-broker.service
	direct_stage_runtime "$mount" "$runtime"
	install --mode 0644 "$mount/candidate/user/polkit-dialog/fido_locks.py" "$runtime/lib/fido_locks.py"
	# These public provider binaries contain no keys. Keep the original root-only
	# proof provider directory and frozen private proof assets unchanged.
	local crypto=/usr/local/libexec/omarchy-privilege-lab-inbox-crypto
	install --directory --mode 0755 "$crypto" "$crypto/regress" "$crypto/regress/misc" "$crypto/regress/misc/sk-dummy"
	: >"$crypto/.nobackup"
	install --mode 0755 "$mount/ssh-sk-helper" "$crypto/ssh-sk-helper"
	install --mode 0755 "$mount/inbox-cli-software-key-helper.py" "$crypto/software-key-helper.py"
	install --mode 0755 "$mount/sk-dummy.so" "$crypto/regress/misc/sk-dummy/sk-dummy.so"
	direct_prepare_user_runtime
	install --directory --owner 1000 --group 1000 --mode 0700 /home/ntw/.ssh
	for path in 0406 0407; do
		install --owner 1000 --group 1000 --mode 0600 "/etc/omarchy-privilege/handles/$path" \
			"/home/ntw/.ssh/id_ed25519_sk_ntw_$path"
	done
	install --mode 0755 "$mount/inbox-cli-registration-fixture.py" "$runtime/inbox-cli-registration-fixture.py"
	# A root-only second /etc view keeps the requester enrollment on Main.
	for source in /etc/omarchy-privilege/*; do
		path=${source##*/}
		case $path in public-enrollment-v2.json | root-policy-v1.json | seat-inbox-v1.json) continue ;; esac
		cp -a -- "$source" "/root/inbox-cli-seat/etc/$path"
	done
	install --directory --mode 0755 /run/sshd
	/usr/bin/python3 -B -I -c \
		'import json,sys; from pathlib import Path; value=json.loads(Path(sys.argv[1]).read_bytes()); Path(sys.argv[2]).write_text("\n".join(item["public_key"] for item in value["keys"])+"\n")' \
		/etc/omarchy-privilege/public-enrollment-v2.json /etc/ssh/inbox-cli-authorized-keys
	chmod 0644 /etc/ssh/inbox-cli-authorized-keys
	# The cloud image may already listen on port 22. Replace that guest listener
	# with this loopback-only fixture before any software-key authentication.
	for path in sshd.socket sshd.service; do
		if systemctl is-active --quiet "$path"; then systemctl stop "$path"; fi
	done
	# Unlock only the disposable account's password field; every password method is disabled.
	usermod --password '*' ntw
	cat >/root/inbox-cli-sshd.conf <<'EOF'
Port 22
ListenAddress 127.0.0.1
HostKey /etc/ssh/ssh_host_ed25519_key
PidFile /run/inbox-cli-sshd.pid
AuthorizedKeysFile /etc/ssh/inbox-cli-authorized-keys
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers ntw
UsePAM no
StrictModes yes
AllowAgentForwarding no
AllowTcpForwarding no
X11Forwarding no
PermitTunnel no
EOF
	/usr/bin/sshd -D -e -f /root/inbox-cli-sshd.conf >/run/inbox-cli-sshd.log 2>&1 &
	ssh_pid=$!
	# Installed native root service, fixed installed children, shared genuine guest PIDs.
	unshare --mount --propagation private /usr/bin/bash -c "
		set -euo pipefail
		# Match the installed omarchy-privilege-seat.service contract.
		umask 0022
		mount --bind /root/inbox-cli-seat/etc /etc/omarchy-privilege
		mount --bind \"\$1\" /var/lib/omarchy-privilege/identity/seat-broker-ed25519
		exec /usr/libexec/omarchy-privilege/privilege-seat-popup-service
	" inbox-seat "/var/lib/omarchy-privilege-staging/proof-assets/$plan_sha/seat-broker-ed25519" \
		>/run/inbox-cli-seat-service.log 2>&1 &
	seat_pid=$!
	for _ in {1..200}; do
		[[ -S /run/omarchy-privilege-seat/inbox-management.sock ]] && break
		kill -0 "$seat_pid"
		sleep 0.025
	done
	test -S /run/omarchy-privilege-seat/inbox-management.sock
	status=0
	# A stopped broker here detects the same lock conflict as a launcher-held lease.
	flock --shared --nonblock --close /run/omarchy-privilege/authentication.lock \
		timeout --kill-after=5 60 \
		setpriv --reuid 1000 --regid 1000 --init-groups /usr/bin/env \
		PATH=/usr/bin:/bin XDG_RUNTIME_DIR=/run/user/1000 \
		/usr/bin/python3 -B -I -c \
		'import runpy,sys;sys.path.insert(0,sys.argv.pop(1));runpy.run_path(sys.argv.pop(1),run_name="__main__")' \
		"$runtime/lib" "$runtime/inbox-cli-registration-fixture.py" || status=$?
	if [[ $status != 0 ]]; then return "$status"; fi
	/usr/bin/python3 -B -I "$mount/activation-handoff-log.py" encode \
		/run/user/1000/inbox-cli-registration.json /run/inbox-cli-registration.frames
	direct_emit_report_frames /run/inbox-cli-registration.frames
	kill -- "$seat_pid" "$ssh_pid"
	wait "$seat_pid" || status=$?
	wait "$ssh_pid" || status=$?
	printf 'OMARCHY_INBOX_REGISTRATION complete=1 accepted=false\n'
}

inbox_registration_finish() {
	local status=$? log_file cleanup_status
	trap - EXIT
	for log_file in /run/inbox-cli-seat-service.log /run/inbox-cli-sshd.log; do
		if [[ -f $log_file && ! -L $log_file ]]; then
			if ! printf 'OMARCHY_INBOX_REGISTRATION diagnostic=%s\n' "$log_file"; then
				if ((status == 0)); then status=1; fi
			fi
			if ! tail --bytes=16384 -- "$log_file"; then
				if ((status == 0)); then status=1; fi
			fi
		fi
	done
	if sync; then :; else
		cleanup_status=$?
		printf 'OMARCHY_INBOX_REGISTRATION cleanup_failed=sync status=%s\n' "$cleanup_status" || :
		if ((status == 0)); then status=$cleanup_status; fi
	fi
	if ! printf 'OMARCHY_INBOX_REGISTRATION guest_exit=%s\n' "$status"; then
		if ((status == 0)); then status=1; fi
	fi
	if systemctl poweroff; then :; else
		cleanup_status=$?
		printf 'OMARCHY_INBOX_REGISTRATION cleanup_failed=poweroff status=%s\n' "$cleanup_status" || :
		if ((status == 0)); then status=$cleanup_status; fi
	fi
	return "$status"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
	inbox_registration_require_guest
	trap inbox_registration_finish EXIT
	inbox_registration_main
fi
