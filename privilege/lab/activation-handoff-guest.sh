#!/usr/bin/env bash
# Fresh disposable guest proof; production enrollment and lifecycle do the work.
set -euo pipefail

proof_suite=${1:?suite required}
case $proof_suite in
activation-handoff-success | activation-handoff-root | activation-handoff-public | activation-handoff-authority | activation-handoff-send-failure | activation-handoff-launcher) ;;
*) exit 64 ;;
esac
emit() { printf 'OMARCHY_PRIVILEGE_LAB %s\n' "$1"; }

load_helpers() {
	local mount=/run/omarchy-privilege-lab-handoff-seed runtime device
	test "$(id -u)" = 0
	test "$(cat /etc/omarchy-privilege-lab-guest)" = omarchy-privilege-lab-v1
	test "$(cat /sys/class/dmi/id/product_name)" = PrivilegeLab
	test "$(cat /sys/class/dmi/id/product_serial)" = omarchy-privilege-lab-v1
	device=/dev/sr0
	test "$(blkid --output value --match-tag LABEL "$device")" = cidata
	test "$(blockdev --getro "$device")" = 1
	install --directory --mode 0700 "$mount"
	mount --read-only "$device" "$mount"
	(cd "$mount" && sha256sum --check --status "$proof_suite-seed.sha256")
	cmp -- "$0" "$mount/activation-handoff-guest.sh"
	runtime=/run/omarchy-privilege-lab-handoff-helpers.sh
	sed \
		-e "s/install-activate-seed.sha256/$proof_suite-seed.sha256/g" \
		-e "s@\"[$]0\"@\"\$mount/install-activate-guest.sh\"@g" \
		-e '/^trap /,$d' "$mount/install-activate-guest.sh" >"$runtime"
	chmod 0700 "$runtime"
	# shellcheck source=/dev/null
	source "$runtime"
}

bootstrap_recovery_policy() {
	/usr/bin/python3 -B -I /run/omarchy-privilege-lab-handoff-seed/activation-handoff-observe.py "bootstrap-$1" "$2"
}

prepare_handoff_enrollment() {
	local mount=/run/omarchy-privilege-lab-handoff-seed runtime rewritten expected_plan_line signable_plan_line
	runtime=/run/omarchy-privilege-lab-handoff-enrollment.sh
	sed \
		-e 's/install-enroll-fixture.py/install-activate-fixture.py/g' \
		-e "s/install-enroll-seed.sha256/$proof_suite-seed.sha256/g" \
		-e "s@\"[$]0\"@\"\$mount/install-enroll-guest.sh\"@g" \
		-e 's@    umount /var/lib@    :@' \
		-e "s@    umount \"\$data_mount\"@    :@" \
		-e "s@    umount \"\$mount\"@    :@" \
		-e "/^    .*install-image-fixture.py.* install$/i\\    bootstrap_recovery_policy stage \"\$candidate_hash\"" \
		-e "/^    plan_sha=/i\\    bootstrap_recovery_policy release \"\$candidate_hash\"" \
		-e '/^trap /,$d' "$mount/install-enroll-guest.sh" >"$runtime"
	if [[ $proof_suite == activation-handoff-launcher ]]; then
		expected_plan_line="    plan_sha=\$(/usr/bin/python3 -B -I \"\$mount/install-activate-fixture.py\" \"\$candidate_hash\" \"\$profile_dir\")"
		signable_plan_line="    plan_sha=\$(/usr/bin/python3 -B -I \"\$mount/install-activate-fixture.py\" --signable-owner-keys \"\$candidate_hash\" \"\$profile_dir\")"
		rewritten=$(mktemp /run/omarchy-privilege-lab-handoff-enrollment-rewritten.XXXXXXXX) || return 1
		if ! awk -v expected="$expected_plan_line" -v replacement="$signable_plan_line" '
			$0 == expected { count++; print replacement; next }
			{ print }
			END { if (count != 1) exit 1 }
		' "$runtime" >"$rewritten"; then
			rm -f -- "$rewritten"
			return 1
		fi
		mv -- "$rewritten" "$runtime" || {
			rm -f -- "$rewritten"
			return 1
		}
	fi
	chmod 0700 "$runtime"
	# shellcheck source=/dev/null
	source "$runtime"
	main
	trap - RETURN
}

proof_main() {
	local observer_log observer_status observer_suite=$proof_suite
	load_helpers
	prepare_handoff_enrollment
	trap - RETURN
	assert_fixture_route
	cmp /usr/libexec/omarchy-privilege/lifecycle.py \
		/run/omarchy-privilege-lab-handoff-seed/privilege/packaging/lifecycle.py
	if [[ $proof_suite == activation-handoff-launcher ]]; then observer_suite=activation-handoff-success; fi
	observer_log=$(mktemp /run/omarchy-privilege-lab-handoff-observer.XXXXXXXX)
	if /usr/bin/python3 -B -I /run/omarchy-privilege-lab-handoff-seed/activation-handoff-observe.py "$observer_suite" >"$observer_log" 2>&1; then
		observer_status=0
	else
		observer_status=$?
	fi
	publish_observer_log "$observer_log" /run/omarchy-privilege-lab-handoff-seed/activation-handoff-log.py
	[[ $observer_status == 0 ]]
	attest_observer "$observer_log" "$observer_suite"
	if [[ $proof_suite == activation-handoff-launcher ]]; then run_launcher_probe; fi
	emit "$proof_suite passed"
}

publish_observer_log() {
	local log=$1 codec=$2 line
	/usr/bin/python3 -B -I "$codec" encode "$log" "$log.frames" || return "$?"
	while IFS= read -r line; do emit "handoff_observer=$line"; done <"$log"
	# Both loops run in this shell, preserving the trusted service journal PID.
	while IFS= read -r line; do emit "$line"; done <"$log.frames"
}

attest_observer() {
	local log=$1 observer_suite=${2:-$proof_suite} check count line record matched
	local -a checks=(captured_enrolled_live_sources_equal production_prepare closed_witness_pending enabled_stays_closed)
	local -a records=("handoff_case=${observer_suite#activation-handoff-} topology=laptop/laptop/main" "handoff_case_complete=${observer_suite#activation-handoff-}")
	case $observer_suite in
	activation-handoff-success) checks+=(root_peer_success sequential_duplicate) ;;
	activation-handoff-root) checks+=(drift_root) ;;
	activation-handoff-public) checks+=(drift_public) ;;
	activation-handoff-authority) checks+=(drift_authority) ;;
	activation-handoff-send-failure) checks+=(send_failure_native_recovery) ;;
	*) return 64 ;;
	esac
	for check in "${checks[@]}"; do records+=("handoff_check $check passed"); done
	while IFS= read -r line; do
		if [[ $line == *'OMARCHY_PRIVILEGE_LAB handoff_check '* || $line == *'OMARCHY_PRIVILEGE_LAB handoff_case='* || $line == *'OMARCHY_PRIVILEGE_LAB handoff_case_complete='* ]]; then
			matched=false
			for record in "${records[@]}"; do
				if [[ $line == "OMARCHY_PRIVILEGE_LAB $record" ]]; then matched=true; fi
			done
			if [[ $matched != true ]]; then return 70; fi
		fi
	done <"$log"
	for record in "${records[@]}"; do
		count=$(grep -Fxc -- "OMARCHY_PRIVILEGE_LAB $record" "$log") || count=0
		if [[ $count != 1 ]]; then return 70; fi
	done
	for check in "${checks[@]}"; do emit "handoff_check $check passed"; done
}

seed_entry_hash() {
	local name=$1 manifest=/run/omarchy-privilege-lab-handoff-seed/"$proof_suite-seed.sha256"
	awk -v name="$name" '
		$2 == name { count++; hash = $1 }
		END { if (count == 1 && hash ~ /^[0-9a-f]{64}$/) print hash; else exit 1 }
	' "$manifest"
}

require_root_regular() {
	local path=$1 mode=$2
	test -f "$path" && test ! -L "$path" && test "$(stat -c '%u:%g:%a' "$path")" = "0:0:$mode"
}

stage_launcher_asset() {
	local mount=$1 source_name=$2 destination=$3 mode=$4 expected actual
	expected=$(seed_entry_hash "$source_name")
	test -f "$mount/$source_name" && test ! -L "$mount/$source_name"
	actual=$(sha256sum -- "$mount/$source_name" | awk '{print $1}')
	test "$actual" = "$expected"
	install --owner root --group root --mode "$mode" "$mount/$source_name" "$destination"
	require_root_regular "$destination" "$mode"
	actual=$(sha256sum -- "$destination" | awk '{print $1}')
	test "$actual" = "$expected"
}

snapshot_common() {
	local snapshot=$1 expected_state=$2 line key value index canonical
	local -a lines keys=(version request_id route_id scope_id caller_uid caller_pid caller_start_identity caller_cgroup broker_pid broker_start_identity boot_sha256 profile_epoch policy_generation state)
	mapfile -t lines <"$snapshot"
	((${#lines[@]} == ${#keys[@]})) || return 1
	for index in "${!keys[@]}"; do
		line=${lines[index]}
		key=${keys[index]}
		[[ $line == "$key="* ]] || return 1
		value=${line#*=}
		case $key in
		version) [[ $value == 1 ]] || return 1 ;;
		request_id | route_id | scope_id) [[ $value =~ ^[0-9a-f]{32}$ ]] || return 1 ;;
		caller_uid) [[ $value == 1000 ]] || return 1 ;;
		caller_pid | broker_pid) [[ $value =~ ^[1-9][0-9]*$ && $value -gt 1 ]] || return 1 ;;
		caller_start_identity | caller_cgroup | broker_start_identity | profile_epoch | policy_generation) [[ $value =~ ^[1-9][0-9]*$ ]] || return 1 ;;
		boot_sha256) [[ $value =~ ^[0-9a-f]{64}$ ]] || return 1 ;;
		state) [[ $value == "$expected_state" ]] || return 1 ;;
		esac
	done
	[[ ${lines[11]#*=} == "${lines[12]#*=}" ]] || return 1
	canonical=$(mktemp /run/omarchy-privilege-lab-active-ledger-canonical.XXXXXXXX)
	if ! printf '%s\n' "${lines[@]}" >"$canonical" || ! cmp --silent -- "$snapshot" "$canonical"; then
		rm -f -- "$canonical"
		return 1
	fi
	rm -f -- "$canonical"
	printf '%s\n' "${lines[@]:0:${#lines[@]}-1}"
}

attest_launcher_snapshots() {
	local markers=$1 phase encoded expected_hash decoded common reencoded decoded_size
	local -a phases=(prepared authenticating settled)
	local -a common_files
	for phase in "${phases[@]}"; do
		encoded=$(awk -v prefix="OMARCHY_PRIVILEGE_LAB active_ledger_${phase}_snapshot_b64=" '
			substr($0, 1, length(prefix)) == prefix { count++; value = substr($0, length(prefix) + 1) }
			END { if (count == 1 && value ~ /^[A-Za-z0-9+/]+={0,2}$/) print value; else exit 1 }
		' "$markers") || return 1
		((${#encoded} <= 1368)) || return 1
		expected_hash=$(awk -v prefix="OMARCHY_PRIVILEGE_LAB active_ledger_${phase}_snapshot_sha256=" '
			substr($0, 1, length(prefix)) == prefix { count++; value = substr($0, length(prefix) + 1) }
			END { if (count == 1 && value ~ /^[0-9a-f]{64}$/) print value; else exit 1 }
		' "$markers") || return 1
		decoded=$(mktemp "/run/omarchy-privilege-lab-active-ledger-$phase.XXXXXXXX")
		if ! printf '%s' "$encoded" | base64 --decode >"$decoded"; then
			rm -f -- "$decoded"
			return 1
		fi
		decoded_size=$(wc -c <"$decoded")
		((decoded_size > 0 && decoded_size <= 1024)) || {
			rm -f -- "$decoded"
			return 1
		}
		reencoded=$(base64 --wrap=0 "$decoded") || {
			rm -f -- "$decoded"
			return 1
		}
		[[ $reencoded == "$encoded" ]] || {
			rm -f -- "$decoded"
			return 1
		}
		[[ $expected_hash == "$(sha256sum -- "$decoded" | awk '{print $1}')" ]] || {
			rm -f -- "$decoded"
			return 1
		}
		common=$(mktemp "/run/omarchy-privilege-lab-active-ledger-common-$phase.XXXXXXXX")
		if ! snapshot_common "$decoded" "$phase" >"$common"; then
			rm -f -- "$decoded" "$common"
			return 1
		fi
		rm -f -- "$decoded"
		common_files+=("$common")
	done
	cmp --silent -- "${common_files[0]}" "${common_files[1]}" && cmp --silent -- "${common_files[0]}" "${common_files[2]}" || return 1
	for common in "${common_files[@]}"; do rm -f -- "$common"; done
}

require_launcher_marker_stream() {
	local markers=$1 canonical
	local -a lines
	mapfile -t lines <"$markers"
	((${#lines[@]} == 14)) || return 1
	canonical=$(mktemp /run/omarchy-privilege-lab-active-ledger-marker-stream.XXXXXXXX)
	if ! printf '%s\n' "${lines[@]}" >"$canonical" || ! cmp --silent -- "$markers" "$canonical"; then
		rm -f -- "$canonical"
		return 1
	fi
	rm -f -- "$canonical"
}

attest_launcher_markers() {
	local markers=$1 line check count matched
	local -a checks=(
		active_ledger_loaded_active_instance
		active_ledger_runtime_eligibility_captured
		active_ledger_actual_route_bound
		active_ledger_prepared_before_challenge
		active_ledger_authenticating_before_first_poll
		active_ledger_settled_after_polkit_receipt
		active_ledger_truthful_finished_zero
		active_ledger_disposable_guest_compatibility_limited
	)
	require_launcher_marker_stream "$markers" || return 1
	while IFS= read -r line; do
		matched=false
		for check in "${checks[@]}"; do
			if [[ $line == "OMARCHY_PRIVILEGE_LAB $check passed" ]]; then matched=true; fi
		done
		for check in prepared authenticating settled; do
			if [[ $line == "OMARCHY_PRIVILEGE_LAB active_ledger_${check}_snapshot_b64="* || $line == "OMARCHY_PRIVILEGE_LAB active_ledger_${check}_snapshot_sha256="* ]]; then matched=true; fi
		done
		[[ $matched == true ]] || return 1
	done <"$markers"
	for check in "${checks[@]}"; do
		count=$(grep -Fxc -- "OMARCHY_PRIVILEGE_LAB $check passed" "$markers") || count=0
		((count == 1)) || return 1
	done
	attest_launcher_snapshots "$markers" || return 1
	for check in "${checks[@]}"; do emit "handoff_check $check passed"; done
}

publish_launcher_evidence() {
	local markers=$1 line count=0
	attest_launcher_markers "$markers" || return 1
	while IFS= read -r line; do
		[[ $line == 'OMARCHY_PRIVILEGE_LAB '* && ${#line} -le 1536 ]] || return 1
		emit "handoff_launcher_evidence $line" || return 1
		((++count))
	done <"$markers"
	((count == 14))
}

prepare_launcher_runtime() {
	local path owner mode
	for path in /run/user /run/user/1000 /run/user/1000/omarchy-auth-prompts; do
		case $path in
		/run/user) owner=0:0 mode=755 ;;
		*) owner=1000:1000 mode=700 ;;
		esac
		if [[ -e $path || -L $path ]]; then
			test -d "$path" && test ! -L "$path"
			test "$(stat -c '%u:%g:%a' "$path")" = "$owner:$mode"
		else
			install --directory --owner "${owner%:*}" --group "${owner#*:}" --mode "$mode" "$path"
		fi
	done
	test ! -e /run/user/1000/omarchy-auth-prompts/authority-turn.sock
	test ! -L /run/user/1000/omarchy-auth-prompts/authority-turn.sock
	test ! -e /run/user/1000/omarchy-auth-prompts/pkexec.lock
	test ! -L /run/user/1000/omarchy-auth-prompts/pkexec.lock
}

launcher_process_start() {
	local pid=$1 stat
	local -a fields
	[[ $pid =~ ^[1-9][0-9]*$ ]] || return 1
	stat=$(cat "/proc/$pid/stat") || return 1
	read -r -a fields <<<"${stat##*) }"
	[[ ${fields[19]:-} =~ ^[1-9][0-9]*$ ]] || return 1
	printf '%s\n' "${fields[19]}"
}

launcher_regular_sha256() {
	test -f "$1" && test ! -L "$1" || return 1
	sha256sum -- "$1" | awk '{print $1}'
}

launcher_capture_immutable() {
	local output=$1 polkit_pid polkit_start path name digest
	polkit_pid=$(systemctl show --property MainPID --value polkit.service) || return 1
	polkit_start=$(launcher_process_start "$polkit_pid") || return 1
	test "$(readlink -f -- "/proc/$polkit_pid/exe")" = /usr/lib/polkit-1/polkitd || return 1
	: >"$output"
	for name in mode profile_epoch activation_ack authority witness root_policy public_enrollment; do
		case $name in
		mode) path=/var/lib/omarchy-privilege/mode ;;
		profile_epoch) path=/var/lib/omarchy-privilege/profile-epoch ;;
		activation_ack) path=/var/lib/omarchy-privilege/activation-transaction-v1 ;;
		authority) path=/run/omarchy-privilege/authority-instance-v1 ;;
		witness) path=/run/omarchy-privilege-broker/current-policy-witness-v1 ;;
		root_policy) path=/etc/omarchy-privilege/root-policy-v1.json ;;
		public_enrollment) path=/etc/omarchy-privilege/public-enrollment-v2.json ;;
		esac
		digest=$(launcher_regular_sha256 "$path") || return 1
		[[ $digest =~ ^[0-9a-f]{64}$ ]] || return 1
		printf '%s_sha256=%s\n' "$name" "$digest" >>"$output" || return 1
	done
	printf 'polkit_pid=%s\npolkit_start=%s\n' "$polkit_pid" "$polkit_start" >>"$output"
	grep -Fqx 'mode_sha256='"$(printf 'enabled\n' | sha256sum | awk '{print $1}')" "$output" || return 1
}

launcher_require_empty_bytes() {
	local path=$1 sample bytes status
	test -f "$path" && test ! -L "$path" || return 1
	sample=$(mktemp /run/omarchy-privilege-lab-empty-byte.XXXXXXXX) || return 1
	if dd if="$path" of="$sample" bs=1 count=1 status=none; then
		status=0
	else
		status=$?
	fi
	if ((status != 0)); then
		rm -f -- "$sample" || return 1
		return "$status"
	fi
	bytes=$(wc -c <"$sample") || {
		rm -f -- "$sample" || return 1
		return 1
	}
	rm -f -- "$sample" || return 1
	[[ $bytes == 0 ]]
}

launcher_normalize_lock_device_inode() {
	local device_inode=$1 major minor inode
	IFS=: read -r major minor inode <<<"$device_inode"
	[[ $major =~ ^[0-9a-fA-F]+$ && $minor =~ ^[0-9a-fA-F]+$ && $inode =~ ^[1-9][0-9]*$ ]] || return 1
	printf '%x:%x:%s\n' "$((16#$major))" "$((16#$minor))" "$inode"
}

launcher_lock_device_inode() {
	local path=$1 metadata major minor inode
	metadata=$(stat -Lc '%Hd:%Ld:%i' "$path") || return 1
	IFS=: read -r major minor inode <<<"$metadata"
	[[ $major =~ ^[0-9]+$ && $minor =~ ^[0-9]+$ && $inode =~ ^[1-9][0-9]*$ ]] || return 1
	launcher_normalize_lock_device_inode "$(printf '%x:%x:%s' "$((10#$major))" "$((10#$minor))" "$inode")"
}

launcher_normalize_ofd_lock_record() {
	local fdinfo=$1 expected_device_inode=$2 normalized raw_device_inode lock_type advisory mode lock_pid start end
	expected_device_inode=$(launcher_normalize_lock_device_inode "$expected_device_inode") || return 1
	normalized=$(LC_ALL=C awk '
		$1 == "lock:" {
			lock_lines++
			if ($2 ~ /^[0-9]+:$/ && $3 == "OFDLCK" && $4 == "ADVISORY" &&
				$5 == "WRITE" && $6 == "-1" && $8 == "0" &&
				$9 == "EOF" && NF == 9) {
				matches++
				record = $3 " " $4 " " $5 " " $6 " " $7 " " $8 " " $9
			}
		}
		END {
			if (lock_lines == 1 && matches == 1) print record
			else exit 1
		}
	' "$fdinfo") || return 1
	read -r lock_type advisory mode lock_pid raw_device_inode start end <<<"$normalized"
	[[ $lock_type == OFDLCK && $advisory == ADVISORY && $mode == WRITE && $lock_pid == -1 && $start == 0 && $end == EOF ]] || return 1
	raw_device_inode=$(launcher_normalize_lock_device_inode "$raw_device_inode") || return 1
	[[ $raw_device_inode == "$expected_device_inode" ]] || return 1
	printf 'OFDLCK ADVISORY WRITE -1 %s 0 EOF\n' "$raw_device_inode"
}

launcher_proc_locks_has_record() {
	local locks_file=$1 normalized_record=$2 expected_device_inode status
	test -f "$locks_file" && test ! -L "$locks_file" && test -r "$locks_file" || return 2
	[[ $normalized_record =~ ^OFDLCK\ ADVISORY\ WRITE\ -1\ [0-9a-f]+:[0-9a-f]+:[1-9][0-9]*\ 0\ EOF$ ]] || return 2
	expected_device_inode=${normalized_record#OFDLCK ADVISORY WRITE -1 }
	expected_device_inode=${expected_device_inode%% *}
	expected_device_inode=$(launcher_normalize_lock_device_inode "$expected_device_inode") || return 2
	normalized_record="OFDLCK ADVISORY WRITE -1 $expected_device_inode 0 EOF"
	if LC_ALL=C awk -v expected="$normalized_record" -v device_inode="$expected_device_inode" '
		function canonical_device(raw, fields, count, major, minor) {
			count = split(raw, fields, ":")
			if (count != 3 || fields[1] !~ /^[0-9a-fA-F]+$/ || fields[2] !~ /^[0-9a-fA-F]+$/ || fields[3] !~ /^[1-9][0-9]*$/) return ""
			major = tolower(fields[1]); sub(/^0+/, "", major); if (major == "") major = "0"
			minor = tolower(fields[2]); sub(/^0+/, "", minor); if (minor == "") minor = "0"
			return major ":" minor ":" fields[3]
		}
		{
			canonical = canonical_device($6)
			if (canonical == device_inode) mentioned = 1
		}
		canonical_device($6) == device_inode {
			relevant++
			if (NF != 8 || $1 !~ /^[0-9]+:$/ || $2 !~ /^(OFDLCK|POSIX|FLOCK|LEASE)$/ ||
				$3 != "ADVISORY" || $4 !~ /^(READ|WRITE)$/ || $5 !~ /^-?[0-9]+$/ ||
				$7 !~ /^[0-9]+$/ || $8 !~ /^(EOF|[0-9]+)$/) {
				malformed = 1
				next
			}
			record = $2 " " $3 " " $4 " " $5 " " canonical_device($6) " " $7 " " $8
			if (record == expected) matches++
			else foreign = 1
		}
		END {
			if (malformed || foreign || matches > 1) exit 2
			if (matches == 1 && relevant == 1) exit 0
			if (relevant == 0 && !mentioned) exit 1
			exit 2
		}
	' "$locks_file"; then
		return 0
	else
		status=$?
		if ((status == 1)); then return 1; fi
		return 2
	fi
}

launcher_assert_quiescent() {
	local status path entries initialized task broker_pid
	status=$(/usr/bin/python3 -I /usr/libexec/omarchy-privilege/broker-control.py --quiesce) || return 1
	[[ $status == '{"active_committed_jobs":0,"admission_closed":true,"scopes_closed":true}' ]] || return 1
	for path in /var/lib/omarchy-privilege/outcomes /var/lib/omarchy-privilege/authentication-settlement-v1 /var/lib/omarchy-privilege/scopes /sys/fs/cgroup/omarchy-privilege; do
		test -d "$path" && test ! -L "$path" || return 1
	done
	entries=$(find /var/lib/omarchy-privilege/outcomes -mindepth 1 -maxdepth 1 -printf '%f\n') || return 1
	[[ $entries == outcomes.lock ]] || return 1
	initialized=$(cat /var/lib/omarchy-privilege/authentication-settlement-v1/.initialized-v1) || return 1
	[[ $initialized == version=1 ]] || return 1
	entries=$(find /var/lib/omarchy-privilege/authentication-settlement-v1 -mindepth 1 -maxdepth 1 -printf '%f\n') || return 1
	[[ $entries == .initialized-v1 ]] || return 1
	entries=$(find /var/lib/omarchy-privilege/scopes -mindepth 1 -maxdepth 1 -print -quit) || return 1
	[[ -z $entries ]] || return 1
	entries=$(find /sys/fs/cgroup/omarchy-privilege -mindepth 1 -maxdepth 1 -type d -print -quit) || return 1
	[[ -z $entries ]] || return 1
	launcher_require_empty_bytes /sys/fs/cgroup/omarchy-privilege/cgroup.procs || return 1
	broker_pid=$(systemctl show --property MainPID --value omarchy-privilege-broker.service) || return 1
	[[ $broker_pid =~ ^[1-9][0-9]*$ ]] || return 1
	for task in /proc/"$broker_pid"/task/*; do
		test -d "$task" && test ! -L "$task" || return 1
		launcher_require_empty_bytes "$task/children" || return 1
	done
}

launcher_require_immutable_equal() {
	cmp --silent -- "$1" "$2"
}

launcher_verified_job_scope() {
	if [[ $1 == true && $2 == true && $3 == true ]]; then
		printf '%s\n' '{"count":1,"outcome":"finished-zero"}'
	else
		printf '%s\n' '{"count":null,"outcome":"unverified"}'
	fi
}

launcher_remove_verified_socket() {
	local path=$1 expected_id=$2 actual_id
	test -S "$path" && test ! -L "$path" || return 1
	actual_id=$(stat -c '%d:%i' "$path") || return 1
	[[ $actual_id == "$expected_id" ]] || return 1
	test "$(stat -c '%U:%G:%a' "$path")" = root:wheel:660 || return 1
	rm -- "$path" || return 1
	test ! -e "$path" && test ! -L "$path"
}

publish_launcher_fence() {
	local evidence=$1 encoded digest
	encoded=$(base64 --wrap=0 "$evidence") || return 1
	((${#encoded} <= 10924)) || return 1
	digest=$(sha256sum -- "$evidence" | awk '{print $1}') || return 1
	[[ $digest =~ ^[0-9a-f]{64}$ ]] || return 1
	emit "handoff_launcher_fence_b64=$encoded" || return 1
	emit "handoff_launcher_fence_sha256=$digest" || return 1
}

launcher_emit_wrapper_path_diagnostic() {
	local name=$1 path=$2 exists=false type=absent metadata owner_uid=unknown owner_gid=unknown mode=unknown size=unknown
	if [[ -e $path || -L $path ]]; then
		exists=true
		if [[ -L $path ]]; then
			type=symlink
		elif [[ -d $path ]]; then
			type=directory
		elif [[ -f $path ]]; then
			type=regular
		elif [[ -S $path ]]; then
			type=socket
		elif [[ -b $path ]]; then
			type=block
		elif [[ -c $path ]]; then
			type=character
		elif [[ -p $path ]]; then
			type=fifo
		else
			type=other
		fi
		if metadata=$(stat -c '%u:%g:%a:%s' -- "$path" 2>/dev/null); then
			IFS=: read -r owner_uid owner_gid mode size <<<"$metadata"
			if [[ ! $owner_uid =~ ^[0-9]{1,10}$ || ! $owner_gid =~ ^[0-9]{1,10}$ || ! $mode =~ ^[0-7]{3,4}$ || ! $size =~ ^[0-9]{1,20}$ ]]; then
				type='metadata-unavailable'
				owner_uid=unknown
				owner_gid=unknown
				mode=unknown
				size=unknown
			fi
		else
			type='metadata-unavailable'
		fi
	fi
	emit "launcher_diagnostic dependency=$name exists=$exists type=$type owner=$owner_uid:$owner_gid mode=$mode size=$size" || :
}

launcher_emit_wrapper_diagnostics() {
	launcher_emit_wrapper_path_diagnostic scratch-parent /run/omarchy-privilege-lab || :
	launcher_emit_wrapper_path_diagnostic signer-wrapper /usr/local/libexec/omarchy-privilege-lab-sign || :
	launcher_emit_wrapper_path_diagnostic proof-signer /var/lib/omarchy-privilege-lab/crypto/privilege-sign || :
	launcher_emit_wrapper_path_diagnostic ssh-sk-helper /var/lib/omarchy-privilege-lab/crypto/ssh-sk-helper || :
	launcher_emit_wrapper_path_diagnostic provider /var/lib/omarchy-privilege-lab/crypto/regress/misc/sk-dummy/sk-dummy.so || :
	launcher_emit_wrapper_path_diagnostic selected-handle /etc/omarchy-privilege/handles/0407 || :
	launcher_emit_wrapper_path_diagnostic copied-key /var/lib/omarchy-privilege-lab/crypto/approval-key || :
}

prepare_launcher_signer_scratch() {
	local path=${1:?scratch path required} parent metadata
	parent=${path%/*}
	test -d "$parent" && test ! -L "$parent" || return 1
	metadata=$(stat -c '%u:%g:%a' "$parent") || return 1
	[[ $metadata == 0:0:755 ]] || return 1
	if [[ -e $path || -L $path ]]; then
		test -d "$path" && test ! -L "$path" || return 1
	else
		install --directory --owner root --group root --mode 0700 "$path" || return 1
	fi
	test -d "$path" && test ! -L "$path" || return 1
	metadata=$(stat -c '%u:%g:%a' "$path") || return 1
	[[ $metadata == 0:0:700 ]]
}

launcher_require_open_idle_broker() {
	/usr/bin/env -i /usr/bin/python3 -B -I - "$1" <<'PYTHON' || return 1
import socket
import struct
import sys

with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as broker:
    broker.settimeout(3)
    broker.connect("/run/omarchy-privilege-broker/broker.sock")
    pid, uid, _ = struct.unpack("3i", broker.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    if pid != int(sys.argv[1]) or uid != 0:
        raise SystemExit("post-recovery broker identity differs")
    broker.sendall(b"PMNS\x01")
    if broker.recv(32) != b"PMNA\x01" + bytes(6):
        raise SystemExit("post-recovery broker admission is not open and idle")
PYTHON
}

launcher_activate_before_legacy_injection() {
	local id record saved attempt broker
	read -r id </run/omarchy-privilege-lab-interrupted-id || return 1
	[[ $id =~ ^[0-9a-f]{32}$ ]] || return 1
	record=/var/lib/omarchy-privilege/authentication-settlement-v1/$id
	require_root_regular "$record" 600 || return 1
	saved=$(mktemp /run/omarchy-privilege-lab-interrupted-record.XXXXXXXX) || return 1
	# Keep the synthetic interruption out of the ledger during normal admission setup.
	mv -- "$record" "$saved" || return 1
	/usr/local/libexec/privilege_authority_suite prepare-guest-running-recovery || return 1
	systemctl start omarchy-privilege-broker.service || return 1
	for ((attempt = 0; attempt < 50; ++attempt)); do
		if [[ -S /run/omarchy-privilege-broker/broker.sock ]]; then break; fi
		sleep 0.1
	done
	test -S /run/omarchy-privilege-broker/broker.sock || return 1
	/usr/bin/env -i /usr/bin/python3 -B -I /usr/libexec/omarchy-privilege/lifecycle.py restart </dev/null >&2 || return 1
	broker=$(systemctl show --property MainPID --value omarchy-privilege-broker.service) || return 1
	[[ $broker =~ ^[1-9][0-9]*$ ]] || return 1
	launcher_require_open_idle_broker "$broker" || return 1
	test ! -e "$record" && test ! -L "$record" || return 1
	install --owner root --group root --mode 0600 "$saved" "$record" || return 1
	rm -f -- "$saved" || return 1
	printf '%s\n' "$broker"
}

launcher_verify_post_recovery_reactivation() {
	local previous=$1 retired_broker=$2 id outcome outcome_before broker current
	read -r id </run/omarchy-privilege-lab-interrupted-id || return 1
	[[ $id =~ ^[0-9a-f]{32}$ ]] || return 1
	outcome=/var/lib/omarchy-privilege/outcomes/o-$id
	outcome_before=$(launcher_regular_sha256 "$outcome") || return 1
	/usr/bin/env -i /usr/bin/python3 -B -I /usr/libexec/omarchy-privilege/lifecycle.py restart </dev/null || return 1
	current=$(mktemp /run/omarchy-privilege-lab-recovered-runtime.XXXXXXXX) || return 1
	launcher_capture_immutable "$current" || return 1
	diff -u <(grep -E '^(profile_epoch|root_policy|public_enrollment)_sha256=' "$previous") \
		<(grep -E '^(profile_epoch|root_policy|public_enrollment)_sha256=' "$current") || return 1
	[[ $(launcher_regular_sha256 "$outcome") == "$outcome_before" ]] || return 1
	broker=$(systemctl show --property MainPID --value omarchy-privilege-broker.service) || return 1
	[[ $broker =~ ^[1-9][0-9]*$ && $broker != "$retired_broker" ]] || return 1
	launcher_require_open_idle_broker "$broker" || return 1
	emit 'handoff_check interrupted_authentication_reactivated passed'
}

run_launcher_probe() {
	local mount=/run/omarchy-privilege-lab-handoff-seed marker_file marker_reader native_log native_markers native_status
	local crypto=/var/lib/omarchy-privilege-lab/crypto handle=/etc/omarchy-privilege/handles/0407
	local fence immutable_before immutable_after_quiesce immutable_after_probe broker_pid broker_start broker_exe outcomes_id outcomes_lock_id socket_id fd fd_count=0 ofd_lock_record unit_state
	prepare_launcher_runtime || return 1
	fence=$(mktemp /run/omarchy-privilege-lab-launcher-fence.XXXXXXXX) || return 1
	immutable_before=$(mktemp /run/omarchy-privilege-lab-launcher-immutable-before.XXXXXXXX) || return 1
	immutable_after_quiesce=$(mktemp /run/omarchy-privilege-lab-launcher-immutable-quiesce.XXXXXXXX) || return 1
	immutable_after_probe=$(mktemp /run/omarchy-privilege-lab-launcher-immutable-probe.XXXXXXXX) || return 1
	launcher_capture_immutable "$immutable_before" || return 1
	launcher_assert_quiescent || return 1
	broker_pid=$(systemctl show --property MainPID --value omarchy-privilege-broker.service) || return 1
	broker_start=$(launcher_process_start "$broker_pid") || return 1
	broker_exe=$(readlink -f -- "/proc/$broker_pid/exe") || return 1
	[[ $broker_exe == /usr/libexec/omarchy-privilege/privilege-broker ]] || return 1
	test -S /run/omarchy-privilege-broker/broker.sock && test ! -L /run/omarchy-privilege-broker/broker.sock || return 1
	test "$(stat -c '%U:%G:%a' /run/omarchy-privilege-broker/broker.sock)" = root:wheel:660 || return 1
	socket_id=$(stat -c '%d:%i' /run/omarchy-privilege-broker/broker.sock) || return 1
	outcomes_id=$(stat -Lc '%d:%i' /var/lib/omarchy-privilege/outcomes/outcomes.lock) || return 1
	outcomes_lock_id=$(launcher_lock_device_inode /var/lib/omarchy-privilege/outcomes/outcomes.lock) || return 1
	for fd in /proc/"$broker_pid"/fd/*; do
		[[ $(stat -Lc '%d:%i' "$fd") == "$outcomes_id" ]] || continue
		ofd_lock_record=$(launcher_normalize_ofd_lock_record "/proc/$broker_pid/fdinfo/${fd##*/}" "$outcomes_lock_id") || return 1
		((++fd_count))
	done
	((fd_count == 1)) || return 1
	launcher_proc_locks_has_record /proc/locks "$ofd_lock_record" || return "$?"
	launcher_capture_immutable "$immutable_after_quiesce" || return 1
	launcher_require_immutable_equal "$immutable_before" "$immutable_after_quiesce" || return 1
	launcher_assert_quiescent || return 1
	systemctl stop omarchy-privilege-broker.service || return 1
	unit_state=$(systemctl show --property ActiveState --value omarchy-privilege-broker.service) || return 1
	[[ $unit_state == inactive ]] || return 1
	test ! -d "/proc/$broker_pid" || return 1
	test ! -e "/proc/$broker_pid/fd" || return 1
	if launcher_proc_locks_has_record /proc/locks "$ofd_lock_record"; then
		return 1
	else
		unit_state=$?
	fi
	((unit_state == 1)) || return "$unit_state"
	launcher_remove_verified_socket /run/omarchy-privilege-broker/broker.sock "$socket_id" || return 1
	require_root_regular "$handle" 600
	test -d /usr/local/libexec && test ! -L /usr/local/libexec && test "$(stat -c '%u:%g:%a' /usr/local/libexec)" = 0:0:755
	test ! -e /usr/local/libexec/privilege_authority_suite && test ! -L /usr/local/libexec/privilege_authority_suite
	stage_launcher_asset "$mount" authority-suite /usr/local/libexec/privilege_authority_suite 755
	install --directory --owner root --group root --mode 0700 "$crypto/regress/misc/sk-dummy"
	stage_launcher_asset "$mount" authority-one-sign /usr/local/libexec/omarchy-privilege-lab-sign 755
	stage_launcher_asset "$mount" proof-signer "$crypto/privilege-sign" 755
	stage_launcher_asset "$mount" ssh-sk-helper "$crypto/ssh-sk-helper" 755
	stage_launcher_asset "$mount" sk-dummy.so "$crypto/regress/misc/sk-dummy/sk-dummy.so" 755
	require_root_regular "$crypto/regress/misc/sk-dummy/sk-dummy.so" 755 || return 1
	install --owner root --group root --mode 0600 "$handle" "$crypto/approval-key"
	require_root_regular "$crypto/approval-key" 600
	cmp -- "$handle" "$crypto/approval-key"
	marker_file=$(mktemp /run/omarchy-privilege-lab-active-ledger-markers.XXXXXXXX)
	require_root_regular "$marker_file" 600
	exec {marker_reader}<"$marker_file"
	exec 3<>"$marker_file"
	rm -f -- "$marker_file"
	native_log=$(mktemp /run/omarchy-privilege-lab-active-ledger-native.XXXXXXXX)
	prepare_launcher_signer_scratch /run/omarchy-privilege-lab || return 1
	launcher_emit_wrapper_diagnostics
	if /usr/local/libexec/privilege_authority_suite run-active-launcher-ledger >"$native_log" 2>&1; then
		native_status=0
	else
		native_status=$?
	fi
	exec 3>&-
	native_markers=$(mktemp /run/omarchy-privilege-lab-active-ledger-records.XXXXXXXX)
	if ! cat <&"$marker_reader" >"$native_markers"; then
		exec {marker_reader}<&-
		return 1
	fi
	exec {marker_reader}<&-
	if ((native_status != 0)); then
		printf 'activation launcher native exit=%s\n' "$native_status" >&2
		sed -n '1,64p' "$native_log" >&2
		return 1
	fi
	if [[ $(grep -Fxc 'privilege_agent stage=retirement_confirmed' "$native_log") != 2 ]]; then
		printf 'activation launcher agent retirement was not confirmed\n' >&2
		sed -n '1,64p' "$native_log" >&2
		return 1
	fi
	publish_launcher_evidence "$native_markers" || return 1
	launcher_capture_immutable "$immutable_after_probe" || return 1
	launcher_require_immutable_equal "$immutable_before" "$immutable_after_probe" || return 1
	{
		printf 'version=1\npre_stop_phase=quiesced\nbroker_pid=%s\nbroker_start=%s\nbroker_exe=%s\noutcomes_lock_dev_inode=%s\nbroker_socket_dev_inode=%s\nbroker_children_empty=true\nofd_lock_record=%s\nbroker_identity_dead=true\nbroker_unit_inactive=true\nofd_lock_absent_after=true\nold_socket_removed=true\n' "$broker_pid" "$broker_start" "$broker_exe" "$outcomes_id" "$socket_id" "$ofd_lock_record"
		printf 'quiesce_status={"active_committed_jobs":0,"admission_closed":true,"scopes_closed":true}\noutcomes_entries=outcomes.lock\nauth_initialized=version=1\nauth_entries=.initialized-v1\nscopes_empty=true\ncgroup_children_empty=true\ncgroup_procs_empty=true\n'
		sed 's/^/before_/' "$immutable_before"
		printf 'post_probe_phase=verified\n'
		sed 's/^/after_/' "$immutable_after_probe"
		printf 'immutable_unchanged=true\n'
	} >"$fence" || return 1
	publish_launcher_fence "$fence" || return 1
	emit 'handoff_check launcher_store_owner_fenced passed'
	broker_pid=$(launcher_activate_before_legacy_injection) || return 1
	emit 'handoff_check interrupted_authentication_started_with_admission_open passed'
	/usr/local/libexec/privilege_authority_suite verify-guest-stock-replacement "$broker_pid" || return 1
	emit 'handoff_check interrupted_authentication_stock_replacement passed'
	launcher_verify_post_recovery_reactivation "$immutable_before" "$broker_pid" || return 1
}

guest_failure() {
	local line=$1 status=$2
	trap - ERR INT TERM EXIT
	# Keep the original failure even if its diagnostic or cleanup commands fail.
	emit "activation_handoff error line=$line suite=$proof_suite" || :
	if ! sync; then emit 'activation_handoff cleanup_failed=sync' || :; fi
	if ! systemctl poweroff; then emit 'activation_handoff cleanup_failed=poweroff' || :; fi
	exit "$status"
}

run_handoff_guest() {
	local guest_exit_status=0
	set -E
	trap 'guest_failure "$LINENO" "$?"' ERR
	trap 'guest_failure "$LINENO" 130' INT
	trap 'guest_failure "$LINENO" 143' TERM
	trap 'guest_exit_status=$?; if [[ $guest_exit_status -ne 0 ]]; then guest_failure "$LINENO" "$guest_exit_status"; fi' EXIT
	proof_main
	sync
	systemctl poweroff
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
	run_handoff_guest
fi
