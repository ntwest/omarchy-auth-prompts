#!/usr/bin/env bash
# Collect a fresh isolated runtime probe from a separately committed source snapshot.
set -euo pipefail
umask 077

inbox_probe_require_clean_cleanup() {
	local search_status
	if rg --quiet 'OMARCHY_INBOX_PROBE cleanup_failed=' "$1"; then
		return 65
	else
		search_status=$?
		if [[ $search_status != 1 ]]; then return "$search_status"; fi
	fi
}

inbox_probe_main() {
	[[ ${OMARCHY_PRIVILEGE_LAB:-} == 1 && $# == 1 ]] || return 69
	local repo snapshot=$1 attempt seed qemu qemu_img accelerator=tcg name status
	repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
	[[ $snapshot == /* && -d $snapshot/.git && ! -L $snapshot ]]
	[[ -z $(git -C "$snapshot" status --porcelain --untracked-files=all) ]]
	[[ -f $snapshot/../source-inputs.sha256 ]]
	(cd -- "$snapshot" && sha256sum --check --status ../source-inputs.sha256)
	qemu=$(command -v qemu-system-x86_64)
	install --directory --mode 0700 "$repo/.privilege-build/inbox-probe-attempts"
	attempt=$(mktemp --directory "$repo/.privilege-build/inbox-probe-attempts/runtime.XXXXXXXX")
	: >"$attempt/.nobackup"
	printf '{"accepted":false,"collection":"preparing"}\n' >"$attempt/collection.json"
	printf '%s\n' "$attempt"
	git -C "$snapshot" rev-parse HEAD >"$attempt/source-commit"
	cp -- "$snapshot/../source-inputs.sha256" "$attempt/source-inputs.sha256"
	cp -- "$snapshot/../source-links.tsv" "$attempt/source-links.tsv"
	cmake -S "$snapshot/privilege/native" -B "$snapshot/.privilege-build/native" \
		-G Ninja -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_BUILD_TYPE=RelWithDebInfo \
		>"$attempt/configure.log" 2>&1
	cmake --build "$snapshot/.privilege-build/native" --parallel 2 --target \
		omarchy_privilege_seat_service omarchy_privilege_seat_inbox_controller_process \
		omarchy_privilege_seat_inbox_relay privilege_seat_inbox_process_supervisor_test \
		privilege_seat_inbox_controller_runtime_test >"$attempt/build.log" 2>&1
	# Reuse authenticated baseline preparation and isolated QEMU argument construction.
	local direct_prepared_build=''
	local -a direct_qemu_args=()
	# The snapshot path is dynamic; the helper itself is frozen in source-inputs.sha256.
	# shellcheck source=/dev/null
	source "$snapshot/privilege/lab/direct-queued-run.sh"
	direct_verify_sources "$snapshot" "$attempt/source-inputs.sha256" "$attempt/source-links.tsv"
	direct_prepare_private_baseline "$repo" "$attempt"
	for name in prepare.sh guest-run.sh image.lock arch-boxes.asc; do
		cmp -- "$snapshot/privilege/lab/$name" "$attempt/preparation/privilege/lab/$name"
	done
	qemu_img="$direct_prepared_build/tools/qemu-img-11.1.2-1/usr/bin/qemu-img"
	seed="$attempt/seed"
	install --directory --mode 0700 "$seed"
	install --mode 0600 "$snapshot/privilege/lab/inbox-cli-probe-guest.sh" "$seed/direct-queued-guest.sh"
	for name in privilege_seat_inbox_process_supervisor_test privilege_seat_inbox_controller_runtime_test; do
		install --mode 0755 "$snapshot/.privilege-build/native/$name" "$seed/$name"
	done
	install --mode 0755 "$snapshot/.privilege-build/native/omarchy_privilege_seat_service" "$seed/privilege-seat-service"
	install --mode 0755 "$snapshot/.privilege-build/native/omarchy_privilege_seat_inbox_controller_process" "$seed/privilege-seat-inbox-controller"
	install --mode 0755 "$snapshot/.privilege-build/native/omarchy_privilege_seat_inbox_relay" "$seed/privilege-seat-inbox-relay"
	cp -- "$attempt/source-commit" "$seed/source-commit"
	printf 'true\n' >"$seed/direct-queued-case"
	: >"$seed/omarchy-privilege-lab-direct-queued"
	printf 'instance-id: inbox-probe-%s\nlocal-hostname: omarchy-privilege-lab\n' "${attempt##*/}" >"$seed/meta-data"
	printf '#cloud-config\nssh_deletekeys: false\nssh_genkeytypes: []\n' >"$seed/user-data"
	direct_record_seed "$seed" "$attempt/seed-manifest.sha256"
	cp -- "$attempt/seed-manifest.sha256" "$seed/direct-queued-seed.sha256"
	xorriso -as mkisofs -quiet -volid cidata -joliet -rock -output "$attempt/seed.iso" "$seed" >"$attempt/iso.log" 2>&1
	"$qemu_img" create -q -f qcow2 -F qcow2 -b "$direct_prepared_build/images/privilege-lab-overlay.qcow2" "$attempt/root.qcow2"
	"$qemu_img" create -q -f qcow2 -F raw -b "$direct_prepared_build/images/privilege-lab-data.raw" "$attempt/data.qcow2"
	if [[ -r /dev/kvm && -w /dev/kvm ]]; then accelerator=kvm; fi
	direct_build_qemu_arguments "$attempt/root.qcow2" "$attempt/data.qcow2" "$attempt/seed.iso" "$attempt/serial.log" "$accelerator"
	printf '%s\0' "$qemu" "${direct_qemu_args[@]}" >"$attempt/qemu-argv.nul"
	sha256sum "$attempt/seed.iso" "$qemu" "$qemu_img" "${BASH_SOURCE[0]}" >"$attempt/host-tools-and-seed.sha256"
	direct_verify_sources "$snapshot" "$attempt/source-inputs.sha256" "$attempt/source-links.tsv"
	direct_verify_seed "$seed" "$attempt/seed-manifest.sha256"
	status=0
	timeout --foreground 300 "$qemu" "${direct_qemu_args[@]}" || status=$?
	printf '%s\n' "$status" >"$attempt/qemu.exit"
	[[ $status == 0 ]]
	direct_verify_sources "$snapshot" "$attempt/source-inputs.sha256" "$attempt/source-links.tsv"
	direct_verify_seed "$seed" "$attempt/seed-manifest.sha256"
	sha256sum --check --status "$attempt/host-tools-and-seed.sha256"
	(cd -- "$direct_prepared_build/images" && sha256sum --check --status prepared-disks.sha256)
	# Fixed lines from the trusted guest entry are bounded probe evidence, never acceptance.
	[[ $(rg -c 'OMARCHY_INBOX_PROBE complete=1 accepted=false' "$attempt/serial.log") == 1 ]]
	[[ $(rg -c 'OMARCHY_INBOX_PROBE guest_exit=0' "$attempt/serial.log") == 1 ]]
	inbox_probe_require_clean_cleanup "$attempt/serial.log" || return
	printf '{"accepted":false,"collection":"complete","probe":"runtime-only"}\n' >"$attempt/collection.json"
	printf 'Fresh bounded guest probe collected: %s\n' "$attempt"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
	inbox_probe_main "$@"
fi
