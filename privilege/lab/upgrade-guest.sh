#!/usr/bin/env bash
# Guest-only legacy enrollment and production upgrade orchestration.
set -euo pipefail
umask 077

upgrade_require_guest() {
	[[ $(id -u) == 0 && $(id -ru) == 0 ]]
	[[ $(cat /etc/omarchy-privilege-lab-guest) == omarchy-privilege-lab-v1 ]]
	[[ $(cat /sys/class/dmi/id/product_name) == PrivilegeLab ]]
	[[ $(cat /sys/class/dmi/id/product_serial) == omarchy-privilege-lab-v1 ]]
	test -f /var/lib/omarchy-privilege-lab-prepared
	test -z "$(find /sys/class/net -mindepth 1 -maxdepth 1 ! -name lo -print -quit)"
	test -z "$(find /sys/bus/usb/devices -mindepth 1 -maxdepth 1 -name 'usb*' -print -quit)"
}

upgrade_emit_frames() {
	local frame
	while IFS= read -r frame; do printf 'OMARCHY_PRIVILEGE_LAB %s\n' "$frame"; done <"$1"
}

upgrade_target_image_arguments() {
	upgrade_image_args=(/usr/bin/python3 -B -I "/var/lib/omarchy-privilege-staging/$1/root/build-policy-image.py"
		--candidate-sha256 "$1" --source-sha256 "$2" --review-sha256 "$3" --machine main --source-preview)
}

upgrade_apply_initial_mode() {
	local seed=$1 epoch_before epoch_after pid_before pid_after output
	if [[ ! -e $seed/initial-mode && ! -L $seed/initial-mode ]]; then return 0; fi
	upgrade_require_guest
	[[ -f $seed/initial-mode && ! -L $seed/initial-mode && $(cat "$seed/initial-mode") == disabled ]]
	epoch_before=$(cat /var/lib/omarchy-privilege/profile-epoch)
	pid_before=$(systemctl show --property=MainPID --value omarchy-privilege-broker.service)
	[[ $epoch_before =~ ^[1-9][0-9]{0,18}$ && $pid_before =~ ^[1-9][0-9]{0,9}$ ]]
	# This is still the captured old helper, before the current candidate is staged.
	output=$(/usr/bin/env -i /usr/bin/python3 -B -I /usr/libexec/omarchy-privilege/lifecycle.py disable)
	[[ $output == '{"active_committed_jobs":0}' ]]
	[[ $(cat /var/lib/omarchy-privilege/mode) == disabled ]]
	systemctl is-active --quiet omarchy-privilege-broker.service
	pid_after=$(systemctl show --property=MainPID --value omarchy-privilege-broker.service)
	epoch_after=$(cat /var/lib/omarchy-privilege/profile-epoch)
	[[ $pid_after == "$pid_before" && $epoch_after =~ ^[1-9][0-9]{0,18}$ ]]
	printf 'OMARCHY_UPGRADE initial_mode=disabled broker_pid=%s epoch_before=%s epoch_after=%s active_committed_jobs=0 old_helper=disable\n' "$pid_after" "$epoch_before" "$epoch_after"
}

upgrade_full_guest() {
	local seed=$1 candidate source review profile image release release_manifest generation plan scenario status checkpoint
	local -a upgrade_image_args=()
	upgrade_require_guest
	candidate=$(cat "$seed/current-candidate-sha256")
	scenario=$(cat "$seed/upgrade-scenario")
	generation=$(cat "$seed/target-generation")
	/usr/bin/python3 -B -I "$seed/upgrade-fixture.py" bootstrap-current "$seed/current-candidate" "$candidate" "$seed/bootstrap-upgrade.py"
	/usr/bin/python3 -B -I "$seed/upgrade-fixture.py" copy-approval "$seed/approval" "$(cat "$seed/approval-profile-sha256")" "$candidate" /var/lib/omarchy-privilege/upgrades/compatibility
	if [[ $scenario == source-order ]]; then
		/usr/bin/python3 -B -I "$seed/upgrade-source-order.py" run --candidate-sha256 "$candidate" --seed "$seed"
		return 0
	fi
	# The production preview inserts the recovery policy only into a measured staged tree.
	/usr/bin/python3 -B -I "/var/lib/omarchy-privilege-staging/$candidate/root/prepare-policy.py" collect-preview --candidate-sha256 "$candidate" --machine main >/run/upgrade-target-inventory.json
	source=$(/usr/bin/python3 -I -c 'import json;print(json.load(open("/run/upgrade-target-inventory.json"))["source_tree_sha256"])')
	review=$(/usr/bin/python3 -B -I "$seed/upgrade-fixture.py" review-target "$seed" "$source")
	upgrade_target_image_arguments "$candidate" "$source" "$review"
	"${upgrade_image_args[@]}"
	profile="/var/lib/omarchy-privilege-staging/profiles/main/$source-$review"
	image=$(/usr/bin/python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["profile"]["image_sha256"])' "$profile/manifest.json")
	release=$(cat "$seed/source-commit")
	release_manifest=$(/usr/bin/python3 -B -I "$seed/upgrade-fixture.py" stage-user-release "$candidate" "$release")
	plan=$(/usr/bin/python3 -B -I "$seed/upgrade-fixture.py" prepare-full "$candidate" "$source" "$review" "$image" "$release" "$release_manifest" "$generation")
	[[ $plan =~ ^[0-9a-f]{64}$ ]]
	/usr/bin/python3 -B -I "$seed/upgrade-fixture.py" preservation-snapshot >/run/upgrade-before.json
	if [[ $scenario == positive-job ]]; then
		/usr/bin/python3 -B -I "$seed/upgrade-fixture.py" positive-job-blocker "$candidate" "$plan" >/run/upgrade-report.json
		return 0
	fi
	if [[ $scenario == modern ]]; then
		/usr/bin/python3 -B -I "$seed/upgrade-fixture.py" masks-absent >/run/upgrade-modern-masks-initial.json
	fi
	checkpoint=none
	case $scenario in
	normal | modern) ;;
	resume | rollback) checkpoint="artifacts-installed" ;;
	resume-backed-up | rollback-backed-up) checkpoint="backed-up" ;;
	resume-profile-prepared | rollback-profile-prepared) checkpoint="profile-prepared" ;;
	resume-user-aligned | rollback-user-aligned) checkpoint="user-aligned" ;;
	ack-crash) checkpoint="native-acknowledged" ;;
	*) return 64 ;;
	esac
	status=0
	/usr/bin/python3 -B -I "$seed/upgrade-fixture.py" coordinator-run "$candidate" "$plan" upgrade "$checkpoint" >/run/upgrade-coordinator.stdout 2>/run/upgrade-coordinator.stderr || status=$?
	if [[ $checkpoint == none ]]; then
		[[ $status == 0 ]]
	else
		[[ $status == 86 ]]
		case $scenario in
		rollback*)
			/usr/bin/python3 -B -I "$seed/upgrade-fixture.py" coordinator-run "$candidate" "$plan" rollback none
			/usr/bin/python3 -B -I "$seed/upgrade-fixture.py" verify-installed "$seed/legacy-fixture"
			;;
		ack-crash)
			if /usr/bin/python3 -B -I "$seed/upgrade-fixture.py" coordinator-run "$candidate" "$plan" rollback none >/run/upgrade-rollback.stdout 2>/run/upgrade-rollback.stderr; then return 1; fi
			grep -q 'automatic rollback is forbidden' /run/upgrade-rollback.stderr
			;;
		*) /usr/bin/python3 -B -I "$seed/upgrade-fixture.py" coordinator-run "$candidate" "$plan" resume none ;;
		esac
	fi
	if [[ $scenario != rollback* ]]; then
		/usr/bin/env -i /usr/bin/python3 -B -I /usr/libexec/omarchy-privilege/lifecycle.py boot-guard </dev/null >/run/upgrade-repeat-boot-guard
		/usr/bin/env -i /usr/libexec/omarchy-privilege/privilege-maintenance-settle </dev/null >/run/upgrade-modern-settlement
		grep -qx 'settlement=complete active_committed_jobs=0' /run/upgrade-modern-settlement
		/usr/bin/env -i /usr/bin/python3 -B -I /usr/libexec/omarchy-privilege/lifecycle.py reactivate </dev/null
		/usr/bin/python3 -B -I "$seed/upgrade-fixture.py" coordinator-run "$candidate" "$plan" resume none
	fi
	if [[ $scenario == modern ]]; then
		/usr/bin/python3 -B -I "$seed/upgrade-fixture.py" modern-upgrade "$candidate" "$plan" "$source" "$review" "$image" "$release" "$release_manifest" >/run/upgrade-report.json
	else
		/usr/bin/python3 -B -I "$seed/upgrade-fixture.py" full-report "$candidate" "$plan" "$scenario" /run/upgrade-before.json >/run/upgrade-report.json
	fi
}

upgrade_mount_data() {
	local seed=$1 data=$2 device size before_uuid
	upgrade_require_guest
	(cd -- "$seed" && sha256sum --check --status direct-queued-seed.sha256)
	device=$(guest_data_device)
	if [[ -d $seed/current-candidate ]]; then
		size=$(cat "$seed/data-size-bytes")
		[[ $size == 4294967296 && $(blockdev --getsize64 "$device") == "$size" ]]
		[[ $(blkid --output value --match-tag TYPE "$device") == ext4 ]]
		before_uuid=$(blkid --output value --match-tag UUID "$device")
		[[ -n $before_uuid ]]
		resize2fs "$device"
		[[ $(blkid --output value --match-tag UUID "$device") == "$before_uuid" ]]
		printf 'OMARCHY_UPGRADE data_capacity=%s filesystem_uuid=%s\n' "$size" "$before_uuid"
	else
		test ! -e "$seed/data-size-bytes"
	fi
	install --directory --mode 0700 "$data"
	mount "$device" "$data"
}

upgrade_guest_main() {
	local seed=/run/omarchy-privilege-lab-upgrade-seed data=/mnt/omarchy-privilege-lab-upgrade-data
	local candidate_sha staged source_sha review_sha profile plan_sha original hostname_before source_pin seed_pin before_repeat
	upgrade_require_guest
	install --directory --mode 0700 "$seed"
	mount --read-only /dev/sr0 "$seed"
	(cd -- "$seed" && sha256sum --check --status direct-queued-seed.sha256)
	cmp -- "$0" "$seed/direct-queued-guest.sh"
	# Load reusable functions without invoking the original enrollment main or traps.
	# shellcheck source=privilege/lab/install-enroll-guest.sh
	source <(sed '/^trap .*ERR$/,$d' "$seed/install-enroll-guest.sh")
	require_lab_guest
	require_absent_live_state
	candidate_sha=$(cat "$seed/legacy-candidate-sha256")
	[[ $candidate_sha =~ ^[0-9a-f]{64}$ ]]
	[[ $(sha256sum "$seed/candidate/manifest.json" | awk '{print $1}') == "$candidate_sha" ]]
	/usr/bin/python3 -B -I "$seed/upgrade-fixture.py" validate-fixture "$seed/legacy-fixture"
	upgrade_mount_data "$seed" "$data"
	prepare_guest_var_lib "$data"
	install --directory --mode 0700 /var/lib/omarchy-privilege-staging
	/usr/bin/python3 -B -I "$seed/candidate/root/install-root.py" stage --candidate "$seed/candidate" --manifest-sha256 "$candidate_sha"
	staged="/var/lib/omarchy-privilege-staging/$candidate_sha"
	/usr/bin/python3 -B -I "$seed/install-image-fixture.py" install
	hostname_before=$(cat /proc/sys/kernel/hostname)
	printf '%s\n' "$hostname_before" >/run/omarchy-upgrade-original-hostname
	printf 'omarchy-main\n' >/proc/sys/kernel/hostname
	/usr/bin/python3 -B -I "$staged/root/prepare-policy.py" collect --candidate-sha256 "$candidate_sha" --machine main >/run/upgrade-inventory.json
	source_sha=$(/usr/bin/python3 -I -c 'import json;print(json.load(open("/run/upgrade-inventory.json"))["source_tree_sha256"])')
	review_sha=$(/usr/bin/python3 -B -I "$seed/install-image-fixture.py" review --root /var/lib/omarchy-privilege-staging --source-sha256 "$source_sha")
	review_sha=${review_sha#review_sha256=}
	[[ $source_sha =~ ^[0-9a-f]{64}$ && $review_sha =~ ^[0-9a-f]{64}$ ]]
	/usr/bin/python3 -B -I "$staged/root/build-policy-image.py" --candidate-sha256 "$candidate_sha" --source-sha256 "$source_sha" --review-sha256 "$review_sha" --machine main
	profile="/var/lib/omarchy-privilege-staging/profiles/main/$source_sha-$review_sha"
	original=$(/usr/bin/python3 -B -I "$seed/install-enroll-fixture.py" "$candidate_sha" "$profile")
	plan_sha=$(/usr/bin/python3 -B -I "$seed/upgrade-fixture.py" legacy-plan "$candidate_sha" "$original")
	/usr/bin/python3 -B -I "$staged/root/install-root.py" enroll --candidate-sha256 "$candidate_sha" --plan-sha256 "$plan_sha" --machine main
	/usr/bin/python3 -B -I "$seed/upgrade-fixture.py" verify-installed "$seed/legacy-fixture"
	# Repeat enrollment must refuse before activation; use the exact old stager.
	before_repeat=$(tree_sha256 /var/lib/omarchy-privilege)
	if /usr/bin/python3 -B -I "$staged/root/install-root.py" enroll --candidate-sha256 "$candidate_sha" --plan-sha256 "$plan_sha" --machine main; then return 1; fi
	[[ $(tree_sha256 /var/lib/omarchy-privilege) == "$before_repeat" ]]
	/usr/bin/python3 -B -I /usr/libexec/omarchy-privilege/lifecycle.py initial-activate
	systemctl is-active --quiet omarchy-privilege-broker.service
	upgrade_apply_initial_mode "$seed"
	source_pin=$(cat "$seed/source-manifest-sha256")
	seed_pin=$(sha256sum "$seed/direct-queued-seed.sha256" | awk '{print $1}')
	if [[ $(cat "$seed/upgrade-scenario") != positive-job && $(cat "$seed/upgrade-scenario") != source-order ]]; then
		/usr/bin/python3 -B -I "$seed/upgrade-fixture.py" observe "$seed/legacy-fixture" "$source_pin" "$seed_pin" >/run/upgrade-report.json
	fi
	if [[ -d $seed/current-candidate ]]; then
		upgrade_full_guest "$seed"
	fi
	/usr/bin/python3 -B -I "$seed/activation-handoff-log.py" encode /run/upgrade-report.json /run/upgrade-report.frames
	upgrade_emit_frames /run/upgrade-report.frames
	printf 'OMARCHY_UPGRADE complete=1 accepted=false\n'
}

upgrade_guest_finish() {
	local status=$? log_file line
	trap - EXIT
	if timeout --kill-after=1s 10s journalctl --boot --unit=omarchy-privilege-broker.service --no-pager --output=cat --lines=100 >/run/upgrade-broker-journal; then
		while IFS= read -r line; do
			if [[ $line =~ ^broker\ (admission-handoff|startup)\ stage=[a-z-]+\ error=[0-9]+$ ]]; then
				printf '%s\n' "$line"
			fi
		done </run/upgrade-broker-journal
	fi
	for log_file in /run/upgrade-coordinator.stderr /run/upgrade-rollback.stderr; do
		if [[ -f $log_file && ! -L $log_file ]]; then
			printf 'OMARCHY_UPGRADE diagnostic=%s\n' "$log_file"
			if ! tail --bytes=8192 -- "$log_file"; then
				printf 'OMARCHY_UPGRADE cleanup_failed=diagnostic\n'
				status=1
			fi
		fi
	done
	if [[ -f /run/omarchy-upgrade-original-hostname ]]; then
		if ! cat /run/omarchy-upgrade-original-hostname >/proc/sys/kernel/hostname; then
			printf 'OMARCHY_UPGRADE cleanup_failed=hostname\n'
			status=1
		fi
	fi
	if ! sync; then
		printf 'OMARCHY_UPGRADE cleanup_failed=sync\n'
		status=1
	fi
	printf 'OMARCHY_UPGRADE guest_exit=%s\n' "$status"
	if ! systemctl poweroff; then
		printf 'OMARCHY_UPGRADE cleanup_failed=poweroff\n'
		return 1
	fi
	return "$status"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
	upgrade_require_guest
	trap upgrade_guest_finish EXIT
	upgrade_guest_main "$@"
fi
