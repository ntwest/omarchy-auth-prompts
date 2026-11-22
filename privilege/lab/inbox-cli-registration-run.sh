#!/usr/bin/env bash
# Collect real production master/controller/PICV evidence, never final PAP2 acceptance.
set -euo pipefail
umask 077

inbox_registration_require_clean_cleanup() {
	local search_status
	if rg --quiet 'OMARCHY_INBOX_REGISTRATION cleanup_failed=' "$1"; then
		return 65
	else
		search_status=$?
		if [[ $search_status != 1 ]]; then return "$search_status"; fi
	fi
}

inbox_registration_host_main() {
	[[ ${OMARCHY_PRIVILEGE_LAB:-} == 1 && $# == 1 ]] || return 69
	local repo snapshot=$1 attempt seed qemu qemu_img accelerator=tcg name status provider candidate
	local direct_prepared_build=''
	local -a direct_qemu_args=()
	repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
	[[ $snapshot == /* && -d $snapshot/.git && ! -L $snapshot ]]
	[[ -z $(git -C "$snapshot" status --porcelain --untracked-files=all) ]]
	(cd -- "$snapshot" && sha256sum --check --status ../source-inputs.sha256)
	qemu=$(command -v qemu-system-x86_64)
	install --directory --mode 0700 "$repo/.privilege-build/inbox-registration-attempts"
	attempt=$(mktemp --directory "$repo/.privilege-build/inbox-registration-attempts/registration.XXXXXXXX")
	: >"$attempt/.nobackup"
	printf '{"accepted":false,"collection":"preparing"}\n' >"$attempt/collection.json"
	printf '%s\n' "$attempt"
	git -C "$snapshot" rev-parse HEAD >"$attempt/source-commit"
	cp -- "$snapshot/../source-inputs.sha256" "$attempt/source-inputs.sha256"
	cp -- "$snapshot/../source-links.tsv" "$attempt/source-links.tsv"
	cmake -S "$snapshot/privilege/native" -B "$snapshot/.privilege-build/native" \
		-G Ninja -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_BUILD_TYPE=RelWithDebInfo \
		>"$attempt/configure.log" 2>&1
	cmake --build "$snapshot/.privilege-build/native" --parallel 2 >"$attempt/build.log" 2>&1
	ctest --test-dir "$snapshot/.privilege-build/native" --output-on-failure --no-tests=error \
		-R 'privilege_(seat_inbox|seat_controller_role|interactive_command_wire)' \
		>"$attempt/native-tests.log" 2>&1
	# The source helper and every copied seed input belong to the committed snapshot.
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
	candidate="$seed/candidate"
	/usr/bin/python3 -I "$snapshot/privilege/packaging/build-production-candidate.py" \
		"$candidate" --crypto-build "$repo/.privilege-build/crypto/review24-production" \
		>"$attempt/candidate-build.log" 2>&1
	sha256sum "$candidate/manifest.json" | awk '{print $1 "  candidate/manifest.json"}' >"$seed/candidate-manifest.sha256"
	local -a scripts=(
		direct-queued-proof.py direct-queued-coordinator.py direct-queued-observe.py direct-queued-evidence.py
		direct-queued-output-fixture.py queued-proof-observe.py install-enroll-guest.sh install-enroll-fixture.py
		install-image-fixture.py activation-handoff-observe.py activation-handoff-log.py
		inbox-cli-registration-fixture.py inbox-cli-software-key-helper.py
	)
	for name in "${scripts[@]}"; do
		install --mode 0600 "$snapshot/privilege/lab/$name" "$seed/$name"
	done
	install --mode 0600 "$snapshot/privilege/lab/install-enroll-fixture.py" "$seed/install_enroll_fixture.py"
	install --mode 0600 "$snapshot/privilege/lab/inbox-cli-registration-guest.sh" "$seed/direct-queued-guest.sh"
	install --mode 0600 "$snapshot/privilege/lab/direct-queued-guest.sh" "$seed/direct-queued-original-guest.sh"
	install --mode 0600 "$snapshot/privilege/lab/inbox-cli-enroll-fixture.py" "$seed/install-activate-fixture.py"
	install --mode 0600 "$snapshot/privilege/lab/install-activate-fixture.py" "$seed/inbox-cli-original-enroll-fixture.py"
	install --directory --mode 0700 "$seed/privilege/packaging"
	install --mode 0600 "$snapshot/privilege/packaging/lifecycle.py" "$seed/privilege/packaging/lifecycle.py"
	provider="$repo/.privilege-build/crypto/review24-proof"
	install --mode 0600 "$provider/privilege-sign" "$seed/proof-signer"
	install --mode 0600 "$provider/source/ssh-sk-helper" "$seed/ssh-sk-helper"
	install --mode 0600 "$provider/source/regress/misc/sk-dummy/sk-dummy.so" "$seed/sk-dummy.so"
	cp -- "$attempt/source-commit" "$seed/source-commit"
	printf 'true\n' >"$seed/direct-queued-case"
	: >"$seed/omarchy-privilege-lab-direct-queued"
	printf 'instance-id: inbox-registration-%s\nlocal-hostname: omarchy-privilege-lab\n' "${attempt##*/}" >"$seed/meta-data"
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
	timeout --foreground 600 "$qemu" "${direct_qemu_args[@]}" || status=$?
	printf '%s\n' "$status" >"$attempt/qemu.exit"
	[[ $status == 0 ]]
	direct_verify_sources "$snapshot" "$attempt/source-inputs.sha256" "$attempt/source-links.tsv"
	direct_verify_seed "$seed" "$attempt/seed-manifest.sha256"
	sha256sum --check --status "$attempt/host-tools-and-seed.sha256"
	(cd -- "$direct_prepared_build/images" && sha256sum --check --status prepared-disks.sha256)
	/usr/bin/python3 -I "$snapshot/privilege/lab/activation-handoff-log.py" decode \
		"$attempt/serial.log" >"$attempt/guest-report.json"
	direct_verify_report_case "$attempt/guest-report.json" production-inbox-registration
	[[ $(rg -c 'OMARCHY_INBOX_REGISTRATION complete=1 accepted=false' "$attempt/serial.log") == 1 ]]
	[[ $(rg -c 'OMARCHY_INBOX_REGISTRATION guest_exit=0' "$attempt/serial.log") == 1 ]]
	inbox_registration_require_clean_cleanup "$attempt/serial.log" || return
	printf '{"accepted":false,"collection":"complete","probe":"production-registration-only"}\n' >"$attempt/collection.json"
	printf 'Fresh bounded production registration collected: %s\n' "$attempt"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
	inbox_registration_host_main "$@"
fi
