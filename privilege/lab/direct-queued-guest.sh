#!/usr/bin/env bash
# Isolated guest entry; acceptance requires the separate coordinator evidence.
set -euo pipefail
umask 077
set -E

direct_rewrite_enrollment() {
	local source=$1 destination=$2 proof_case=${3:-true} temporary postcommit=0
	test -f "$source" && test ! -L "$source" || return 65
	if [[ $proof_case == frontend-postcommit-loss ]]; then
		postcommit=1
	fi
	temporary=$(mktemp "${destination}.XXXXXXXX") || return 1
	if ! awk -v postcommit="$postcommit" '
		BEGIN {
			quote = sprintf("%c", 39)
			identity = "    test \"$source_hash\" = \"$(sha256sum \"$0\" | awk " quote "{print $1}" quote ")\""
		}
		/^trap / { footer++; stopped = 1 }
		stopped { next }
		$0 == "    device=$(seed_device)" {
			device_count++
			print "    device=/dev/sr0"
			next
		}
		$0 == "    mount=/run/omarchy-privilege-lab-install-enroll-seed" {
			mount_path_count++
			print "    mount=/run/omarchy-privilege-lab-direct-seed"
			next
		}
		$0 == "    install --directory --mode 0700 \"$mount\"" {
			mount_directory_count++
			next
		}
		$0 == "    mount --read-only \"$device\" \"$mount\"" {
			mount_count++
			print "    mountpoint -q \"$mount\""
			print "    test \"$(findmnt --noheadings --mountpoint \"$mount\" --output SOURCE)\" = \"$device\""
			next
		}
		$0 == "    /usr/bin/python3 -I \"$mount/install-image-fixture.py\" install" {
			install_count++
			print "    bootstrap_recovery_policy stage \"$candidate_hash\""
			print $0 " --output-proof" (postcommit ? " --postcommit-proof" : "")
			next
		}
		/^    fixture_output=/ {
			if (index($0, "install-image-fixture.py\" review --root ") == 0) exit 65
			review_count++
			sub(/review --root /, "review --output-proof" (postcommit ? " --postcommit-proof" : "") " --root ")
		}
		/^    plan_sha=/ {
			if (index($0, "install-enroll-fixture.py\" \"$candidate_hash\" \"$profile_dir\"") == 0) exit 65
			plan_count++
			print "    bootstrap_recovery_policy release \"$candidate_hash\""
			sub(/install-enroll-fixture.py\" /, "install-activate-fixture.py\" --signable-owner-keys --target-role-proof ")
		}
		/^    test "\$source_hash" = / {
			if ($0 != identity || sub(/"\$0"/, "\"$mount/install-enroll-guest.sh\"") != 1) exit 65
			identity_count++
		}
		/^    umount / { unmount_count++; next }
		{
			gsub(/install-enroll-seed.sha256/, "direct-queued-seed.sha256")
			print
		}
		END {
			if (install_count != 1 || review_count != 1 || plan_count != 1 ||
			    identity_count != 1 || unmount_count != 3 || footer != 1 ||
			    device_count != 1 || mount_path_count != 1 ||
			    mount_directory_count != 1 || mount_count != 1) exit 65
		}
	' "$source" >"$temporary"; then
		rm -f -- "$temporary"
		return 65
	fi
	if ! chmod 0700 "$temporary" || ! bash -n "$temporary" || ! mv -T -- "$temporary" "$destination"; then
		rm -f -- "$temporary"
		return 1
	fi
}

direct_require_guest() {
	[[ $(id -u) == 0 ]] || return 69
	[[ $(cat /etc/omarchy-privilege-lab-guest) == omarchy-privilege-lab-v1 ]] || return 69
	[[ $(cat /sys/class/dmi/id/product_name) == PrivilegeLab ]] || return 69
	[[ $(cat /sys/class/dmi/id/product_serial) == omarchy-privilege-lab-v1 ]] || return 69
	test -f /var/lib/omarchy-privilege-lab-prepared || return 69
	test ! -e /sys/bus/usb/devices/usb1 || return 69
	test -z "$(find /sys/class/net -mindepth 1 -maxdepth 1 ! -name lo -print -quit)" || return 69
}

bootstrap_recovery_policy() {
	/usr/bin/python3 -B -I /run/omarchy-privilege-lab-direct-seed/activation-handoff-observe.py "bootstrap-$1" "$2"
}

direct_prepare_enrollment() {
	local proof_case=${1:-true} mount=/run/omarchy-privilege-lab-direct-seed runtime=/run/omarchy-privilege-lab-direct-enrollment.sh
	direct_rewrite_enrollment "$mount/install-enroll-guest.sh" "$runtime" "$proof_case"
	# The checked rewrite defines the existing enrollment main without its boot footer.
	# shellcheck source=/dev/null
	source "$runtime"
	main
	trap - RETURN
}

direct_stage_runtime() {
	local mount=$1 runtime=$2 path
	test ! -e "$runtime" && test ! -L "$runtime"
	install --directory --owner root --group root --mode 0755 "$runtime" "$runtime/lib"
	: >"$runtime/.nobackup"
	for path in "$mount"/candidate/user/lib/*.py; do
		test -f "$path" && test ! -L "$path"
		install --owner root --group root --mode 0644 "$path" "$runtime/lib/"
	done
	install --owner root --group root --mode 0755 "$mount/direct-queued-proof.py" "$runtime/direct-queued-proof.py"
	install --owner root --group root --mode 0755 "$mount/direct-queued-coordinator.py" "$runtime/direct-queued-coordinator.py"
	install --owner root --group root --mode 0644 "$mount/queued-proof-observe.py" "$runtime/queued-proof-observe.py"
	install --owner root --group root --mode 0644 "$mount/direct-queued-observe.py" "$runtime/direct-queued-observe.py"
	install --owner root --group root --mode 0644 "$mount/direct-queued-evidence.py" "$runtime/direct-queued-evidence.py"
	install --owner root --group root --mode 0644 "$mount/direct-queued-output-fixture.py" "$runtime/direct-queued-output-fixture.py"
	# Keys stay in the root-only proof bundle. Only the reviewed software provider is staged here.
	install --directory --owner root --group root --mode 0700 \
		"$runtime/crypto" "$runtime/crypto/regress" "$runtime/crypto/regress/misc" "$runtime/crypto/regress/misc/sk-dummy"
	for path in proof-signer ssh-sk-helper; do
		install --owner root --group root --mode 0755 "$mount/$path" "$runtime/crypto/$path"
	done
	install --owner root --group root --mode 0755 "$mount/sk-dummy.so" "$runtime/crypto/regress/misc/sk-dummy/sk-dummy.so"
}

direct_prepare_user_runtime() {
	local parent=${1:-/run/user} directory
	for directory in "$parent" "$parent/1000" "$parent/1000/omarchy-auth-prompts"; do
		if [[ -L $directory || (-e $directory && ! -d $directory) ]]; then
			printf 'Unsafe guest user runtime directory: %s\n' "$directory" >&2
			return 65
		fi
	done
	install --directory --mode 0755 "$parent"
	install --directory --owner 1000 --group 1000 --mode 0700 \
		"$parent/1000" "$parent/1000/omarchy-auth-prompts"
	# The original leaf creates and acquires the shared authentication-turn lock itself.
}

direct_emit_report_frames() {
	local frames=$1 line
	# Keep console status disabled through guest shutdown. Journal forwarding can
	# lag this function, so restoring it here can prefix a trusted frame with
	# an erase-line status overlay after the frame was printed.
	busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 \
		org.freedesktop.systemd1.Manager SetShowStatus s no || return
	while IFS= read -r line; do
		printf 'OMARCHY_PRIVILEGE_LAB %s\n' "$line" || return
	done <"$frames" || return
}

direct_failed() {
	local line=$1 status=$2
	trap - ERR
	printf 'OMARCHY_PRIVILEGE_LAB direct_queued_failed line=%s status=%s\n' "$line" "$status" >&2
	sync
	systemctl poweroff
	return "$status"
}

direct_main() {
	local proof_case=${1:-true} mount=/run/omarchy-privilege-lab-direct-seed device
	local runtime=/usr/local/libexec/omarchy-privilege-lab-direct plan_sha report
	[[ $# -le 1 ]] || return 64
	case $proof_case in
	true | output | frontend-precommit-loss | owner-precommit-loss | frontend-postcommit-loss) ;;
	*) return 64 ;;
	esac
	direct_require_guest || return 69
	trap 'direct_failed "$LINENO" "$?"' ERR
	device=/dev/sr0
	[[ $(blkid --output value --match-tag LABEL "$device") == cidata ]]
	[[ $(blkid --output value --match-tag TYPE "$device") == iso9660 ]]
	[[ $(blockdev --getro "$device") == 1 ]]
	install --directory --mode 0700 "$mount"
	mount --read-only "$device" "$mount"
	(cd "$mount" && sha256sum --check --status direct-queued-seed.sha256)
	cmp -- "$0" "$mount/direct-queued-guest.sh"
	test -f "$mount/omarchy-privilege-lab-direct-queued"

	# Both reviewed mappings must exist before enrollment captures the live policy sources.
	test ! -e /root/omarchy-privilege-output-proof
	install --directory --owner root --group root --mode 0700 /root/omarchy-privilege-output-proof
	printf '%s\n' 'direct queued output proof' >/root/omarchy-privilege-output-proof/present
	chmod 0600 /root/omarchy-privilege-output-proof/present
	test ! -e /root/omarchy-privilege-output-proof/absent
	/usr/bin/python3 -B -I "$mount/direct-queued-output-fixture.py"
	direct_prepare_enrollment "$proof_case"
	plan_sha=$(sha256sum /var/lib/omarchy-privilege/enrollment-plan.json | awk '{print $1}')
	[[ $plan_sha =~ ^[0-9a-f]{64}$ ]]
	/usr/bin/python3 -B -I /usr/libexec/omarchy-privilege/lifecycle.py initial-activate
	systemctl is-active --quiet omarchy-privilege-broker.service
	direct_stage_runtime "$mount" "$runtime"
	direct_prepare_user_runtime
	report=/run/omarchy-privilege-lab-direct-report.json
	test ! -e "$report" && test ! -L "$report"
	/usr/bin/python3 -B -I -c \
		'import runpy,sys;sys.path.insert(0,sys.argv.pop(1));runpy.run_path(sys.argv.pop(1),run_name="__main__")' \
		"$runtime/lib" "$runtime/direct-queued-proof.py" coordinator --case "$proof_case" \
		--assets "/var/lib/omarchy-privilege-staging/proof-assets/$plan_sha" --report "$report"
	# A missing coordinator, an empty report, or a failed invocation cannot attest acceptance.
	test -s "$report" && test ! -L "$report"
	/usr/bin/python3 -B -I "$mount/activation-handoff-log.py" encode "$report" "$report.frames"
	direct_emit_report_frames "$report.frames"
	sync
	systemctl poweroff
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
	direct_main "$@"
fi
