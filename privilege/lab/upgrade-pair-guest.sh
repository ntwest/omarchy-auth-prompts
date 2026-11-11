#!/usr/bin/env bash
# Actual paired guest setup; no approval, job or readiness is synthesized.
set -euo pipefail
umask 077
pair_token_started=0
pair_token_nonce=
pair_token_network=

pair_finish() {
	local status=$?
	trap - EXIT
	if [[ $pair_token_started == 1 ]]; then
		if ! /usr/bin/python3 -B -I /usr/local/libexec/omarchy-privilege-lab-pair/upgrade-pair-desktop.py stop-token "$pair_token_nonce" "$pair_token_network"; then status=65; fi
	fi
	printf 'OMARCHY_UPGRADE_PAIR guest_exit=%s accepted=false\n' "$status"
	sync
	systemctl poweroff
}

pair_stop_guest_network_managers() {
	local unit load active
	local -a units=()
	for unit in cloud-init-local.service cloud-init-network.service cloud-init.service cloud-config.service cloud-final.service systemd-networkd.socket systemd-networkd.service systemd-networkd-wait-online.service NetworkManager.service NetworkManager-wait-online.service sshd.socket sshd.service; do
		load=$(systemctl show "$unit" --property=LoadState --value)
		[[ $load != not-found ]] || continue
		systemctl mask --runtime "$unit"
		units+=("$unit")
	done
	if ((${#units[@]})); then systemctl stop "${units[@]}"; fi
	for unit in "${units[@]}"; do
		active=$(systemctl show "$unit" --property=ActiveState --value)
		[[ $active == inactive || $active == failed ]]
	done
}

pair_main() {
	local seed=/run/omarchy-privilege-lab-pair-seed data=/mnt/omarchy-privilege-lab-pair-data
	local role phase nonce network_sha candidate address iface source review profile main_pin laptop_pin collect_mode blocker_sha
	local -a image_extra=()
	[[ $(id -u) == 0 && $(id -ru) == 0 ]]
	[[ $(cat /etc/omarchy-privilege-lab-guest) == omarchy-privilege-lab-v1 ]]
	[[ $(cat /sys/devices/virtual/dmi/id/product_name) == PrivilegeLab ]]
	[[ $(cat /sys/devices/virtual/dmi/id/product_serial) == omarchy-privilege-lab-v1 ]]
	test -f /var/lib/omarchy-privilege-lab-prepared
	test -z "$(find /sys/bus/usb/devices -mindepth 1 -maxdepth 1 -name 'usb*' -print -quit)"
	trap pair_finish EXIT
	install --directory --mode 0700 "$seed"
	mount --read-only /dev/sr0 "$seed"
	(cd -- "$seed" && sha256sum --check --status direct-queued-seed.sha256)
	cmp -- "$0" "$seed/direct-queued-guest.sh"
	role=$(cat "$seed/role")
	phase=$(cat "$seed/phase")
	nonce=$(cat "$seed/nonce")
	candidate=$(cat "$seed/candidate-sha256")
	[[ $role == main || $role == laptop ]]
	[[ $phase == 1 || $phase == 2 ]]
	[[ $nonce =~ ^[0-9a-f]{64}$ && $candidate =~ ^[0-9a-f]{64}$ ]]
	# Validate exactly one fixed virtio NIC before any network change.
	iface=$(
		/usr/bin/python3 -I - "$role" <<'PY'
import pathlib,re,sys
role=sys.argv[1]
interfaces=list(pathlib.Path('/sys/class/net').iterdir())
nics=[p for p in interfaces if p.name!='lo']
expected='52:54:00:70:61:01' if role=='main' else '52:54:00:70:61:02'
if len(interfaces)!=2 or len(nics)!=1 or re.fullmatch(r'[A-Za-z0-9_-]{1,15}',nics[0].name) is None or (nics[0]/'address').read_text().strip()!=expected or (nics[0]/'device/modalias').read_text().strip()!='virtio:d00000001v00001AF4':
    raise SystemExit('unexpected pair NIC')
print(nics[0].name)
PY
	)
	# Stock SSH socket/service must be unreachable before the fixed pair IP exists.
	pair_stop_guest_network_managers
	sysctl -q -w "net.ipv6.conf.$iface.disable_ipv6=1"
	ip -4 address flush dev "$iface"
	ip link set dev lo up
	ip link set dev "$iface" up
	address=192.0.2.1/30
	if [[ $role == laptop ]]; then address=192.0.2.2/30; fi
	ip address add "$address" dev "$iface"
	network_sha=$(sha256sum "$seed/upgrade-pair-network.json")
	network_sha=${network_sha%% *}
	/usr/bin/python3 -B -I "$seed/upgrade-pair.py" guest-check "$role" "$nonce" "$network_sha"
	# Only a fresh host-created child is resized. Never mkfs or touch its backing.
	udevadm settle --timeout=30
	[[ $(udevadm info --query=property --name /dev/vdb | grep '^ID_SERIAL=') == ID_SERIAL=omarchy-lab-data ]]
	[[ $(blkid --output value --match-tag TYPE /dev/vdb) == ext4 ]]
	if [[ $role == main ]]; then
		[[ $(blockdev --getsize64 /dev/vdb) == 4294967296 ]]
		if [[ $phase == 1 ]]; then resize2fs /dev/vdb; fi
	fi
	install --directory --mode 0700 "$data"
	mount /dev/vdb "$data"
	if [[ $role == laptop ]]; then
		[[ -d $data/usr && -d $data/var-lib ]]
		mount --bind "$data/usr" /usr
	elif [[ ! -d $data/var-lib ]]; then
		install --directory --mode 0755 "$data/var-lib"
		: >"$data/var-lib/.nobackup"
		cp --archive --one-file-system /var/lib/. "$data/var-lib/"
	fi
	mount --bind "$data/var-lib" /var/lib
	if [[ $role == main ]]; then printf 'omarchy-main\n' >/proc/sys/kernel/hostname; else printf 'omarchy-legion-laptop\n' >/proc/sys/kernel/hostname; fi
	install --directory --mode 0755 /usr/local/libexec/omarchy-privilege-lab-pair
	for source in upgrade-pair-enrollment.py upgrade-pair.py upgrade-fixture.py; do
		install --mode 0644 "$seed/$source" "/usr/local/libexec/omarchy-privilege-lab-pair/$source"
	done
	if [[ $phase == 2 ]]; then
		for source in upgrade-pair-release.py upgrade-pair-desktop.py; do
			install --mode 0644 "$seed/$source" "/usr/local/libexec/omarchy-privilege-lab-pair/$source"
			setpriv --reuid=1000 --regid=1000 --init-groups -- /usr/bin/test -r "/usr/local/libexec/omarchy-privilege-lab-pair/$source"
		done
	fi
	# Stage with the selected candidate's real verified installer; no activation.
	if [[ ! -e /var/lib/omarchy-privilege-staging && ! -L /var/lib/omarchy-privilege-staging ]]; then
		mkdir --mode 0700 /var/lib/omarchy-privilege-staging
	fi
	[[ -d /var/lib/omarchy-privilege-staging && ! -L /var/lib/omarchy-privilege-staging ]]
	[[ $(stat -c '%u:%g:%a' /var/lib/omarchy-privilege-staging) == 0:0:700 ]]
	if [[ -d /var/lib/omarchy-privilege-staging/$candidate ]]; then
		/usr/bin/python3 -B -I "$seed/candidate/root/install-root.py" check --candidate "/var/lib/omarchy-privilege-staging/$candidate" --manifest-sha256 "$candidate"
	else
		/usr/bin/python3 -B -I "$seed/candidate/root/install-root.py" stage --candidate "$seed/candidate" --manifest-sha256 "$candidate"
	fi
	if [[ $phase == 1 ]]; then
		/usr/bin/python3 -B -I "$seed/upgrade-pair-enrollment.py" initialize "$role" "$nonce" "$network_sha"
		/usr/bin/python3 -B -I "$seed/upgrade-pair-enrollment.py" public-facts "$role" "$nonce" "$network_sha" "$candidate" >/run/upgrade-pair-public.json
		printf 'OMARCHY_UPGRADE_PAIR_PUBLIC %s\n' "$(base64 --wrap=0 /run/upgrade-pair-public.json)"
		printf 'OMARCHY_UPGRADE_PAIR phase=1 role=%s complete=1 accepted=false\n' "$role"
		return 0
	fi
	main_pin=$(sha256sum "$seed/main-public.json")
	main_pin=${main_pin%% *}
	laptop_pin=$(sha256sum "$seed/laptop-public.json")
	laptop_pin=${laptop_pin%% *}
	/usr/bin/python3 -B -I "$seed/upgrade-pair-enrollment.py" configure-ssh "$role" "$nonce" "$network_sha" "$main_pin" "$laptop_pin"
	for source in sshd.socket sshd.service; do
		if systemctl is-active --quiet "$source"; then systemctl stop "$source"; fi
	done
	install --directory --mode 0755 /run/sshd
	/usr/bin/sshd -D -e -f /etc/ssh/omarchy-privilege-lab-pair/sshd_config >/run/upgrade-pair-sshd.log 2>&1 &
	if [[ $role == laptop ]]; then
		# Wait for the fixed peer before one non-replayed private file transfer.
		/usr/bin/python3 -I - <<'PY'
import socket,time
for attempt in range(60):
    try:
        with socket.create_connection(('192.0.2.1',22),timeout=1):
            break
    except OSError:
        if attempt==59: raise
        time.sleep(1)
PY
		/usr/bin/python3 -B -I "$seed/upgrade-pair-enrollment.py" transfer-handles "$nonce" "$network_sha" "$candidate" "$main_pin" "$laptop_pin"
	else
		for _ in {1..60}; do
			[[ -f /home/ntw/.local/state/omarchy-privilege-lab-pair/owner-0407 ]] && break
			sleep 1
		done
		test -f /home/ntw/.local/state/omarchy-privilege-lab-pair/owner-0406
		test -f /home/ntw/.local/state/omarchy-privilege-lab-pair/owner-0407
	fi
	# Actual controlled AUTH_ADMIN rules, measured and independently reviewed.
	/usr/bin/python3 -B -I "$seed/install-image-fixture.py" install --output-proof --postcommit-proof
	# Both actual paired participants enroll the current full feature at epoch1.
	collect_mode=collect-preview
	image_extra=(--source-preview)
	/usr/bin/python3 -B -I "/var/lib/omarchy-privilege-staging/$candidate/root/prepare-policy.py" "$collect_mode" --candidate-sha256 "$candidate" --machine "$role" >/run/upgrade-pair-policy.json
	source=$(/usr/bin/python3 -I -c 'import json;print(json.load(open("/run/upgrade-pair-policy.json"))["source_tree_sha256"])')
	review=$(/usr/bin/python3 -B -I "$seed/upgrade-pair-harness.py" guest-review "$role" "$source")
	/usr/bin/python3 -B -I "/var/lib/omarchy-privilege-staging/$candidate/root/build-policy-image.py" --candidate-sha256 "$candidate" --source-sha256 "$source" --review-sha256 "$review" --machine "$role" "${image_extra[@]}"
	profile=current-enroll
	/usr/bin/python3 -B -I "$seed/upgrade-pair-enrollment.py" materialize "$role" "$nonce" "$network_sha" "$candidate" "$source" "$review" "$main_pin" "$laptop_pin" "$profile"
	[[ $(cat /var/lib/omarchy-privilege/mode) == maintenance ]]
	for source in upgrade-pair-release.py upgrade-pair-desktop.py; do
		install --mode 0644 "$seed/$source" "/usr/local/libexec/omarchy-privilege-lab-pair/$source"
	done
	/usr/bin/python3 -B -I /usr/local/libexec/omarchy-privilege-lab-pair/upgrade-pair-release.py install-guest "$role" "$nonce" "$network_sha"
	if [[ $role == laptop ]]; then
		/usr/bin/python3 -B -I "$seed/upgrade-pair-desktop.py" prepare "$nonce" "$network_sha"
		pair_token_nonce=$nonce
		pair_token_network=$network_sha
		pair_token_started=1
		/usr/bin/python3 -B -I "$seed/upgrade-pair-desktop.py" start-token "$nonce" "$network_sha"
	fi
	/usr/bin/env -i PATH=/usr/bin:/bin LANG=C.UTF-8 LC_ALL=C.UTF-8 HOME=/root /usr/bin/python3 -B -I /usr/libexec/omarchy-privilege/lifecycle.py initial-activate
	systemctl is-active --quiet omarchy-privilege-broker.service
	/usr/bin/env -i /usr/libexec/omarchy-privilege/policy-image-preparer status
	blocker_sha=
	if [[ -f $seed/blocker-config-sha256 ]]; then
		[[ $role == main ]]
		blocker_sha=$(cat "$seed/blocker-config-sha256")
		[[ $blocker_sha =~ ^[0-9a-f]{64}$ ]]
		/usr/bin/python3 -B -I "$seed/upgrade-pair-blocker.py" prepare "$blocker_sha" "$nonce" "$network_sha"
	fi
	printf 'OMARCHY_UPGRADE_PAIR phase=2 role=%s boundary=interactive-native-activation accepted=false\n' "$role"
	# Observe actual CLI output/native status while the root controller enters real input.
	if [[ -n $blocker_sha ]]; then
		/usr/bin/python3 -B -I "$seed/upgrade-pair-blocker.py" window "$blocker_sha" "$nonce" "$network_sha"
	else
		/usr/bin/python3 -B -I /usr/local/libexec/omarchy-privilege-lab-pair/upgrade-pair-release.py hold-guest "$role" "$nonce" "$network_sha"
	fi
}

pair_main "$@"
