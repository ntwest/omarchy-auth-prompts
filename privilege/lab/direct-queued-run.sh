#!/usr/bin/bash
# Collect one fresh isolated guest attempt; collection never implies acceptance.
set -euo pipefail
umask 077
set -E
PATH=/usr/bin:/bin
export PATH

direct_qemu_args=()

direct_record_seed() (
	set -euo pipefail
	local directory=$1 output=$2
	test -d "$directory" && test ! -L "$directory"
	test -z "$(find "$directory" -xdev -type l -print -quit)"
	cd -- "$directory"
	find . -xdev -type f ! -path ./direct-queued-seed.sha256 -print0 |
		LC_ALL=C sort -z | xargs -0 sha256sum >"$output"
)

direct_verify_seed() (
	set -euo pipefail
	local directory=$1 manifest=$2 actual
	actual=$(mktemp "${directory%/*}/.direct-seed-check.XXXXXXXX")
	trap 'rm -f -- "$actual"' EXIT
	direct_record_seed "$directory" "$actual"
	cmp --silent -- "$manifest" "$actual"
)

direct_build_qemu_arguments() {
	local root=$1 data=$2 seed=$3 serial=$4 accelerator=$5
	case $root$data$seed$serial in *,*) return 65 ;; esac
	case $accelerator in
	kvm) direct_qemu_args=(-accel kvm) ;;
	tcg) direct_qemu_args=(-accel 'tcg,thread=multi') ;;
	*) return 64 ;;
	esac
	direct_qemu_args+=(
		-machine 'q35,usb=off'
		-smbios 'type=1,manufacturer=Omarchy,product=PrivilegeLab,serial=omarchy-privilege-lab-v1'
		-m 4096 -smp 2 -display none -monitor none -no-reboot
		-serial "file:$serial"
		-drive "file=$root,format=qcow2,if=none,id=lab_root"
		-device 'virtio-blk-pci,drive=lab_root,bootindex=0'
		-drive "file=$data,format=qcow2,if=none,id=lab_data"
		-device 'virtio-blk-pci,drive=lab_data,serial=omarchy-lab-data'
		-drive "file=$seed,format=raw,media=cdrom,readonly=on"
		-nic none
	)
}

direct_private_directory() {
	install --directory --mode 0700 "$1"
	: >"$1/.nobackup"
}

direct_prepare_private_baseline() {
	local repo=$1 attempt=$2 private_repo private_build source target name key
	private_repo="$attempt/preparation"
	private_build="$private_repo/.privilege-build"
	direct_private_directory "$private_repo"
	install --directory --mode 0700 "$private_repo/privilege/lab" "$private_build/images" \
		"$private_build/downloads" "$private_build/tools/qemu-img-11.1.2-1/usr/bin"
	for name in prepare.sh guest-run.sh image.lock arch-boxes.asc; do
		install --mode 0600 "$repo/privilege/lab/$name" "$private_repo/privilege/lab/$name"
		cmp -- "$repo/privilege/lab/$name" "$private_repo/privilege/lab/$name"
	done
	chmod 0700 "$private_repo/privilege/lab/prepare.sh"
	for key in filename signature; do
		name=$(awk -F ' = ' -v key="$key" '$1 == key { count++; value=$2 } END { if (count != 1 || value !~ /^"[A-Za-z0-9_.-]+"$/) exit 65; print substr(value, 2, length(value)-2) }' "$repo/privilege/lab/image.lock")
		source="$repo/.privilege-build/images/$name"
		if [[ ! -f $source ]]; then source="$repo/.privilege-build/downloads/$name"; fi
		test -f "$source" && test ! -L "$source"
		cp --reflink=auto -- "$source" "$private_build/images/$name"
	done
	for name in qemu-img-11.1.2-1-x86_64.pkg.tar.zst qemu-img-11.1.2-1-x86_64.pkg.tar.zst.sig; do
		source="$repo/.privilege-build/downloads/$name"
		test -f "$source" && test ! -L "$source"
		cp --reflink=auto -- "$source" "$private_build/downloads/$name"
	done
	source="$repo/.privilege-build/tools/qemu-img-11.1.2-1/usr/bin/qemu-img"
	target="$private_build/tools/qemu-img-11.1.2-1/usr/bin/qemu-img"
	test -f "$source" && test ! -L "$source"
	install --mode 0700 "$source" "$target"
	"$private_repo/privilege/lab/prepare.sh" >"$attempt/prepare.log" 2>&1
	# Keep every baseline and its backing paths inside this attempt, including failures.
	direct_prepared_build=$private_build
}

direct_verify_report_case() {
	/usr/bin/python3 -I - "$1" "$2" <<'PY'
import json
import sys

with open(sys.argv[1], "rb") as stream:
    contents = stream.read(256 * 1024 + 1)
if len(contents) > 256 * 1024:
    raise SystemExit(65)
value: object = json.loads(contents)
if not isinstance(value, dict) or type(value.get("version")) is not int:
    raise SystemExit(65)
if value.get("version") != 1 or value.get("case") != sys.argv[2]:
    raise SystemExit(65)
PY
}

direct_collection_status() {
	local state=$1 status=$2
	printf '{"version":1,"accepted":false,"collection":"%s","exit_code":%d}\n' \
		"$state" "$status" >"$direct_attempt/collection.json"
}

direct_collection_failed() {
	local status=$1
	trap - ERR
	direct_collection_status failed "$status"
	printf 'Direct queued attempt failed; preserved evidence: %s\n' "$direct_attempt" >&2
	return "$status"
}

direct_record_auth_ui_links() (
	set -euo pipefail
	local path target expected
	[[ -d auth-ui && ! -L auth-ui ]] || return 65
	for path in polkit-dialog/AuthUi ssh-askpass/plugin/AuthUi ssh-askpass/privilege-plugin/AuthUi; do
		case $path in
		polkit-dialog/AuthUi) expected=../auth-ui ;;
		*) expected=../../auth-ui ;;
		esac
		IFS= read -r -d '' target < <(readlink -z -- "$path") || return 65
		[[ $target == "$expected" ]] || return 65
		printf '%s\t%s\n' "$path" "$target"
	done
)

direct_verify_sources() {
	local repo=$1 manifest=$2 links=$3
	(
		cd -- "$repo" &&
			sha256sum --check --status "$manifest" &&
			direct_record_auth_ui_links | cmp --silent -- "$links" -
	)
}

direct_host_main() {
	if [[ ${OMARCHY_PRIVILEGE_LAB:-} != 1 ]]; then
		printf 'Set OMARCHY_PRIVILEGE_LAB=1 to run the disposable guest.\n' >&2
		return 69
	fi
	local proof_case=${1:-true} repo build lab source_status source_path qemu qemu_img accelerator=tcg
	local seed_root seed_iso seed_manifest candidate source_manifest source_links provider_root status prepared_build
	[[ $# -le 1 ]] || return 64
	case $proof_case in
	true | output | frontend-precommit-loss | owner-precommit-loss | frontend-postcommit-loss) ;;
	*) return 64 ;;
	esac
	repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
	[[ $repo != *,* ]] || return 65
	build="$repo/.privilege-build"
	lab="$repo/privilege/lab"
	local -a source_roots=(lib privilege tests bin auth-ui polkit-dialog ssh-askpass ssh Makefile install.py pyproject.toml uv.lock .editorconfig)
	source_status=$(git -C "$repo" status --porcelain --untracked-files=normal -- "${source_roots[@]}" ':!privilege/native/build')
	if [[ -n $source_status ]]; then
		printf 'Commit the reviewed proof sources before freezing a guest attempt.\n' >&2
		return 70
	fi
	qemu=$(command -v qemu-system-x86_64) || return 69
	for source_path in xorriso sha256sum timeout flock; do
		command -v "$source_path" >/dev/null || return 69
	done
	direct_private_directory "$build/direct-queued-attempts"
	direct_attempt=$(mktemp --directory "$build/direct-queued-attempts/$proof_case.XXXXXXXX")
	: >"$direct_attempt/.nobackup"
	direct_collection_status preparing 0
	trap 'direct_collection_failed "$?"' ERR
	# This lock covers our own proof entry. It never takes the guest's native outcome lock.
	exec {direct_run_lock}>"$build/direct-queued-attempts/run.lock"
	flock --exclusive --nonblock "$direct_run_lock"
	git -C "$repo" rev-parse HEAD >"$direct_attempt/source-commit"
	source_manifest="$direct_attempt/source-inputs.sha256"
	source_links="$direct_attempt/source-links.tsv"
	(cd "$repo" && direct_record_auth_ui_links) >"$source_links"
	git -C "$repo" ls-files -z -- "${source_roots[@]}" \
		':!polkit-dialog/AuthUi' ':!ssh-askpass/plugin/AuthUi' \
		':!ssh-askpass/privilege-plugin/AuthUi' >"$direct_attempt/source-paths.nul"
	local -a source_paths=()
	mapfile -d '' -t source_paths <"$direct_attempt/source-paths.nul"
	[[ ${#source_paths[@]} -gt 0 ]]
	for source_path in "${source_paths[@]}"; do
		if [[ ! -f $repo/$source_path || -L $repo/$source_path ]]; then
			printf 'Unsupported proof source: %s\n' "$source_path" >&2
			return 65
		fi
	done
	(cd "$repo" && sha256sum -- "${source_paths[@]}") >"$source_manifest"
	"$repo/privilege/native/gate.sh" all >"$direct_attempt/native-gate.log" 2>&1
	direct_prepare_private_baseline "$repo" "$direct_attempt"
	prepared_build=$direct_prepared_build
	direct_verify_sources "$repo" "$source_manifest" "$source_links"
	qemu_img="$prepared_build/tools/qemu-img-11.1.2-1/usr/bin/qemu-img"
	test -x "$qemu_img" && test ! -L "$qemu_img"
	(cd "$prepared_build/images" && sha256sum --check --status prepared-disks.sha256)
	cp -- "$prepared_build/images/prepared-disks.sha256" "$direct_attempt/prepared-disks.sha256"
	seed_root="$direct_attempt/seed"
	direct_private_directory "$seed_root"
	candidate="$seed_root/candidate"
	/usr/bin/python3 -I "$repo/privilege/packaging/build-production-candidate.py" "$candidate" >"$direct_attempt/candidate-build.log" 2>&1
	sha256sum "$candidate/manifest.json" | awk '{print $1 "  candidate/manifest.json"}' >"$seed_root/candidate-manifest.sha256"
	local -a seed_scripts=(
		direct-queued-guest.sh direct-queued-proof.py direct-queued-coordinator.py direct-queued-observe.py direct-queued-evidence.py direct-queued-output-fixture.py queued-proof-observe.py
		install-enroll-guest.sh install-enroll-fixture.py install-activate-fixture.py install-image-fixture.py
		activation-handoff-observe.py activation-handoff-log.py
	)
	for source_path in "${seed_scripts[@]}"; do
		install --mode 0600 "$lab/$source_path" "$seed_root/$source_path"
	done
	install --mode 0600 "$lab/install-enroll-fixture.py" "$seed_root/install_enroll_fixture.py"
	direct_private_directory "$seed_root/privilege/packaging"
	install --mode 0600 "$repo/privilege/packaging/lifecycle.py" "$seed_root/privilege/packaging/lifecycle.py"
	provider_root="$build/crypto/review24-proof"
	install --mode 0600 "$provider_root/privilege-sign" "$seed_root/proof-signer"
	install --mode 0600 "$provider_root/source/ssh-sk-helper" "$seed_root/ssh-sk-helper"
	install --mode 0600 "$provider_root/source/regress/misc/sk-dummy/sk-dummy.so" "$seed_root/sk-dummy.so"
	printf '%s\n' "$proof_case" >"$seed_root/direct-queued-case"
	: >"$seed_root/omarchy-privilege-lab-direct-queued"
	printf 'instance-id: omarchy-direct-%s\nlocal-hostname: omarchy-privilege-lab\n' "${direct_attempt##*/}" >"$seed_root/meta-data"
	printf '#cloud-config\nssh_deletekeys: false\nssh_genkeytypes: []\n' >"$seed_root/user-data"
	seed_manifest="$direct_attempt/seed-manifest.sha256"
	direct_record_seed "$seed_root" "$seed_manifest"
	cp -- "$seed_manifest" "$seed_root/direct-queued-seed.sha256"
	direct_verify_seed "$seed_root" "$seed_manifest"
	seed_iso="$direct_attempt/seed.iso"
	xorriso -as mkisofs -quiet -volid cidata -joliet -rock -output "$seed_iso" "$seed_root" >"$direct_attempt/iso-build.log" 2>&1
	sha256sum "$seed_iso" "$qemu" "$qemu_img" >"$direct_attempt/host-tools-and-seed.sha256"
	"$qemu_img" create -q -f qcow2 -F qcow2 -b "$prepared_build/images/privilege-lab-overlay.qcow2" "$direct_attempt/root.qcow2"
	"$qemu_img" create -q -f qcow2 -F raw -b "$prepared_build/images/privilege-lab-data.raw" "$direct_attempt/data.qcow2"
	if [[ -r /dev/kvm && -w /dev/kvm ]]; then accelerator=kvm; fi
	direct_build_qemu_arguments "$direct_attempt/root.qcow2" "$direct_attempt/data.qcow2" "$seed_iso" "$direct_attempt/serial.log" "$accelerator"
	printf '%s\0' "$qemu" "${direct_qemu_args[@]}" >"$direct_attempt/qemu-argv.nul"
	direct_verify_sources "$repo" "$source_manifest" "$source_links"
	direct_verify_seed "$seed_root" "$seed_manifest"
	sha256sum --check --status "$direct_attempt/host-tools-and-seed.sha256"
	direct_collection_status running 0
	status=0
	timeout --foreground 600 "$qemu" "${direct_qemu_args[@]}" || status=$?
	printf '%s\n' "$status" >"$direct_attempt/qemu.exit"
	direct_verify_sources "$repo" "$source_manifest" "$source_links"
	direct_verify_seed "$seed_root" "$seed_manifest"
	sha256sum --check --status "$direct_attempt/host-tools-and-seed.sha256"
	(cd "$prepared_build/images" && sha256sum --check --status "$direct_attempt/prepared-disks.sha256")
	[[ $status == 0 ]]
	# Decode only the original trusted guest service's bounded journal frames.
	/usr/bin/python3 -I "$lab/activation-handoff-log.py" decode "$direct_attempt/serial.log" >"$direct_attempt/guest-report.json"
	test -s "$direct_attempt/guest-report.json"
	direct_verify_report_case "$direct_attempt/guest-report.json" "$proof_case"
	direct_collection_status complete 0
	printf 'Collected unaccepted guest evidence: %s\n' "$direct_attempt"
	# Acceptance remains false until the coordinator performs the requirement-by-requirement audit.
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
	direct_host_main "$@"
fi
