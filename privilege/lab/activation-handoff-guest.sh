#!/usr/bin/env bash
# Fresh disposable guest proof; production enrollment and lifecycle do the work.
set -euo pipefail

proof_suite=${1:?suite required}
[[ $proof_suite == activation-handoff-* ]] || exit 64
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
	local mount=/run/omarchy-privilege-lab-handoff-seed runtime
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
	chmod 0700 "$runtime"
	# shellcheck source=/dev/null
	source "$runtime"
	main
	trap - RETURN
}

proof_main() {
	local observer_log observer_status
	load_helpers
	prepare_handoff_enrollment
	trap - RETURN
	assert_fixture_route
	cmp /usr/libexec/omarchy-privilege/lifecycle.py \
		/run/omarchy-privilege-lab-handoff-seed/privilege/packaging/lifecycle.py
	observer_log=$(mktemp /run/omarchy-privilege-lab-handoff-observer.XXXXXXXX)
	if /usr/bin/python3 -B -I /run/omarchy-privilege-lab-handoff-seed/activation-handoff-observe.py "$proof_suite" >"$observer_log" 2>&1; then
		observer_status=0
	else
		observer_status=$?
	fi
	publish_observer_log "$observer_log" /run/omarchy-privilege-lab-handoff-seed/activation-handoff-log.py
	[[ $observer_status == 0 ]]
	attest_observer "$observer_log"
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
	local log=$1 check count line record matched
	local -a checks=(captured_enrolled_live_sources_equal production_prepare closed_witness_pending enabled_stays_closed)
	local -a records=("handoff_case=${proof_suite#activation-handoff-} topology=laptop/laptop/main" "handoff_case_complete=${proof_suite#activation-handoff-}")
	case $proof_suite in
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
