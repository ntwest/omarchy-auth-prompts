#!/usr/bin/env bash
# Collect a fresh isolated upgrade guest. Collection never implies acceptance.
set -euo pipefail
umask 077

upgrade_source_manifest() {
	# This code belongs to the invoking host harness, never to the unverified snapshot.
	/usr/bin/python3 -B -I - "$1" "$2" <<'PYTHON'
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys

root = Path(sys.argv[1])
expected = sys.argv[2]
environment = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_OPTIONAL_LOCKS": "0"}
try:
    paths = subprocess.run(
        ["/usr/bin/git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-C", str(root), "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--", ".", ":!privilege/native/build", ":!.privilege-build"],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment, timeout=30,
    ).stdout.split(b"\0")
    if not paths or paths.pop() != b"" or not paths or len(set(paths)) != len(paths):
        raise ValueError("invalid source file list")
    required = {b"privilege/lab/" + name for name in (
        b"upgrade-run.sh", b"direct-queued-run.sh", b"upgrade-guest.sh", b"upgrade-fixture.py",
        b"upgrade-source-order.py",
        b"install-enroll-guest.sh", b"install-enroll-fixture.py", b"install-image-fixture.py", b"activation-handoff-log.py",
    )}
    if not required.issubset(paths):
        raise ValueError("source manifest lacks required lab inputs")
    for encoded in paths:
        relative = Path(os.fsdecode(encoded))
        if relative.is_absolute() or ".." in relative.parts or any(value in encoded for value in (b"\n", b"\r", b"\\")):
            raise ValueError("unsafe source path")
        path = root / relative
        if any(parent.is_symlink() for parent in (path, *path.parents)) or not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError("unsafe source file")
    manifest = subprocess.run(
        [b"/usr/bin/sha256sum", b"--", *paths], cwd=root, check=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment, timeout=60,
    ).stdout
    if hashlib.sha256(manifest).hexdigest() != expected:
        raise ValueError("source manifest SHA256 mismatch")
    sys.stdout.buffer.write(manifest)
except (OSError, ValueError, subprocess.SubprocessError) as error:
    print(f"upgrade source verification: {error}", file=sys.stderr)
    raise SystemExit(65) from error
PYTHON
}

upgrade_qemu_arguments() {
	direct_build_qemu_arguments "$@"
	local index
	for index in "${!direct_qemu_args[@]}"; do
		if [[ ${direct_qemu_args[index]} == "file:$4" ]]; then
			direct_qemu_args[index]=stdio
			return 0
		fi
	done
	return 65
}

upgrade_resize_data_child() {
	local mode=$1 qemu_img=$2 attempt=$3 backing=$4 fixture=$5 child
	if [[ $mode == legacy-compatibility ]]; then return 0; fi
	[[ $mode == full-upgrade* && $attempt == /* && -d $attempt && ! -L $attempt && -f $attempt/.nobackup ]] || return 65
	child="$attempt/data.qcow2"
	[[ -f $child && ! -L $child && -f $backing && ! -L $backing && ! $child -ef $backing ]] || return 65
	[[ ! -e $attempt/data-backing-before.json && ! -e $attempt/data-backing-after.json && ! -e $attempt/data-image.json ]] || return 65
	/usr/bin/python3 -B -I "$fixture" backing-identity "$backing" >"$attempt/data-backing-before.json"
	"$qemu_img" resize -q -f qcow2 "$child" 4G >"$attempt/data-resize.log" 2>&1
	"$qemu_img" info --output=json "$child" >"$attempt/data-image.json"
	/usr/bin/python3 -B -I - "$attempt/data-image.json" "$backing" <<'PYTHON'
import json
import sys
with open(sys.argv[1], "rb") as stream:
    geometry = json.load(stream)
if geometry.get("format") != "qcow2" or geometry.get("virtual-size") != 4294967296 or geometry.get("full-backing-filename") != sys.argv[2]:
    raise SystemExit("fresh child geometry or backing differs")
PYTHON
	/usr/bin/python3 -B -I "$fixture" backing-identity "$backing" >"$attempt/data-backing-after.json"
	cmp --silent -- "$attempt/data-backing-before.json" "$attempt/data-backing-after.json"
}

upgrade_validate_disabled_state() {
	/usr/bin/python3 -B -I - "$1" "$2" <<'PYTHON'
import os
from pathlib import Path
import re
import stat
import sys

limit = 16 * 1024 * 1024
maximum_epoch = 9223372036854775806
marker = b"OMARCHY_UPGRADE initial_mode="
journal = re.compile(rb"\[[ ]{0,8}[0-9]{1,10}\.[0-9]{1,9}\] omarchy-privilege-lab-guest\[[1-9][0-9]{0,9}\]: (.*)")
frame = re.compile(rb"OMARCHY_UPGRADE initial_mode=disabled broker_pid=([1-9][0-9]{0,9}) epoch_before=([1-9][0-9]{0,18}) epoch_after=([1-9][0-9]{0,18}) active_committed_jobs=0 old_helper=disable")
try:
    generation = sys.argv[2]
    if re.fullmatch(r"[1-9][0-9]{0,18}", generation) is None:
        raise ValueError("target generation is not canonical")
    target = int(generation)
    descriptor = os.open(Path(sys.argv[1]), os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as source:
        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
            raise ValueError("serial evidence is not a bounded regular file")
        contents = source.read(limit + 1)
        after = os.fstat(source.fileno())
    if len(contents) != before.st_size or (
        before.st_dev, before.st_ino, before.st_mode, before.st_uid, before.st_gid,
        before.st_nlink, before.st_size, before.st_mtime_ns, before.st_ctime_ns,
    ) != (
        after.st_dev, after.st_ino, after.st_mode, after.st_uid, after.st_gid,
        after.st_nlink, after.st_size, after.st_mtime_ns, after.st_ctime_ns,
    ):
        raise ValueError("serial evidence changed")
    observations = []
    for line in contents.splitlines():
        if marker not in line:
            continue
        wrapped = journal.fullmatch(line)
        record = wrapped[1] if wrapped is not None else line
        parsed = frame.fullmatch(record)
        if parsed is None:
            raise ValueError("disabled-state frame is malformed")
        observations.append(tuple(int(value) for value in parsed.groups()))
    if len(observations) != 1:
        raise ValueError("disabled-state frame is absent or duplicated")
    pid, old_epoch, new_epoch = observations[0]
    if not (1 < pid <= 2147483647 and 0 < old_epoch < new_epoch < target <= maximum_epoch and new_epoch == old_epoch + 1):
        raise ValueError("disabled-state native observations or target disagree")
except (OSError, ValueError) as error:
    print(f"disabled-state evidence: {error}", file=sys.stderr)
    raise SystemExit(65) from error
PYTHON
}

upgrade_host_main() {
	[[ ${OMARCHY_PRIVILEGE_LAB:-} == 1 && $EUID != 0 ]] || return 69
	[[ $# == 9 || $# == 12 ]] || {
		printf 'usage: upgrade-run.sh MODE SNAPSHOT SOURCE_SHA CANDIDATE CANDIDATE_SHA FIXTURE PREPARED_BUILD PREPARED_MANIFEST_SHA ATTEMPTS [APPROVAL_DIRECTORY APPROVAL_PROFILE_SHA TARGET_GENERATION]\n' >&2
		return 64
	}
	local mode=$1 snapshot=$2 source_sha=$3 candidate=$4 candidate_sha=$5 fixture=$6 prepared=$7 prepared_sha=$8 attempts=$9
	local path repo attempt seed legacy_sha qemu qemu_img source_manifest status=0 accelerator=tcg
	local -a direct_qemu_args=()
	local approval=${10:-} approval_sha=${11:-} generation=${12:-} scenario=normal initial_mode=
	case $mode in
	legacy-compatibility) [[ $# == 9 ]] || return 64 ;;
	full-upgrade | full-upgrade-disabled | full-upgrade-modern | full-upgrade-source-order | full-upgrade-resume | full-upgrade-rollback | full-upgrade-ack-crash | full-upgrade-positive-job | full-upgrade-resume-backed-up | full-upgrade-resume-profile-prepared | full-upgrade-resume-user-aligned | full-upgrade-rollback-backed-up | full-upgrade-rollback-profile-prepared | full-upgrade-rollback-user-aligned)
		[[ $# == 12 ]] || {
			printf 'Full upgrade requires externally pinned compatibility approval and authenticated native UpgradePlan target inputs.\n' >&2
			return 69
		}
		[[ $approval == /* && ! -L $approval && $approval_sha =~ ^[0-9a-f]{64}$ && $generation =~ ^[1-9][0-9]{0,18}$ ]] || return 65
		scenario=${mode#full-upgrade}
		scenario=${scenario#-}
		if [[ -z $scenario ]]; then scenario=normal; fi
		if [[ $scenario == disabled ]]; then
			scenario=normal
			initial_mode=disabled
		fi
		;;
	*) return 64 ;;
	esac
	for path in "$snapshot" "$candidate" "$fixture" "$prepared" "$attempts"; do
		[[ $path == /* && $path != *','* && $path != *$'\n'* && $path != *'/../'* && ! -L $path ]] || return 65
	done
	for path in "$source_sha" "$candidate_sha" "$prepared_sha"; do
		[[ $path =~ ^[0-9a-f]{64}$ ]] || return 65
	done
	repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
	# Verify all source bytes before executing any snapshot code or creating an attempt.
	source_manifest=$(upgrade_source_manifest "$snapshot" "$source_sha")
	# The executable harness itself must be among the frozen reviewed inputs.
	cmp -- "${BASH_SOURCE[0]}" "$snapshot/privilege/lab/upgrade-run.sh"
	[[ -z $(git --no-optional-locks -c core.fsmonitor=false -c core.hooksPath=/dev/null -C "$snapshot" status --porcelain --untracked-files=all -- . ':!privilege/native/build' ':!.privilege-build') ]]
	if [[ $mode != legacy-compatibility ]]; then
		/usr/bin/python3 -B -I "$snapshot/privilege/lab/upgrade-fixture.py" validate-approval "$approval" "$approval_sha" "$candidate_sha"
		test -f "$snapshot/privilege/packaging/bootstrap-upgrade.py"
		printf '%s\n' "$source_manifest" | /usr/bin/grep -Eq '^[0-9a-f]{64}  privilege/packaging/bootstrap-upgrade\.py$'
	fi
	# shellcheck source=privilege/lab/direct-queued-run.sh
	source "$snapshot/privilege/lab/direct-queued-run.sh"
	qemu=$(command -v qemu-system-x86_64)
	if [[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]]; then
		accelerator=kvm
	fi
	qemu_img="$prepared/tools/qemu-img-11.1.2-1/usr/bin/qemu-img"
	test -x "$qemu_img" && test ! -L "$qemu_img"
	for path in xorriso sha256sum flock; do command -v "$path" >/dev/null; done
	[[ $(sha256sum "$prepared/images/prepared-disks.sha256" | awk '{print $1}') == "$prepared_sha" ]]
	(cd -- "$prepared/images" && sha256sum --check --status prepared-disks.sha256)
	# Keep attempts under this worktree's private build area; never overwrite one.
	[[ $attempts == "$repo/.privilege-build/"* ]] || return 65
	direct_private_directory "$attempts"
	exec {upgrade_run_lock}>"$attempts/run.lock"
	flock --exclusive --nonblock "$upgrade_run_lock"
	attempt=$(mktemp --directory "$attempts/$mode.XXXXXXXX")
	: >"$attempt/.nobackup"
	export direct_attempt=$attempt
	direct_collection_status preparing 0
	trap 'direct_collection_failed "$?"' ERR
	cp -- "$prepared/images/prepared-disks.sha256" "$attempt/prepared-disks.sha256"
	[[ $(sha256sum "$attempt/prepared-disks.sha256" | awk '{print $1}') == "$prepared_sha" ]]
	sha256sum "$qemu" "$qemu_img" >"$attempt/host-tools.sha256"
	printf '%s\n' "$source_manifest" >"$attempt/source-inputs.sha256"
	git -C "$snapshot" rev-parse HEAD >"$attempt/source-commit"
	seed="$attempt/seed"
	direct_private_directory "$seed"
	/usr/bin/python3 -B -I "$snapshot/privilege/lab/upgrade-fixture.py" validate-fixture "$fixture"
	legacy_sha=$(/usr/bin/python3 -B -I "$snapshot/privilege/lab/upgrade-fixture.py" legacy-candidate "$candidate" "$candidate_sha" "$fixture" "$seed/candidate")
	printf '%s\n' "$legacy_sha" >"$seed/legacy-candidate-sha256"
	printf '%s\n' "$candidate_sha" >"$seed/current-candidate-sha256"
	printf '%s\n' "$source_sha" >"$seed/source-manifest-sha256"
	printf '%s\n' "$scenario" >"$seed/upgrade-scenario"
	if [[ $initial_mode == disabled ]]; then printf '%s\n' "$initial_mode" >"$seed/initial-mode"; fi
	cp -- "$attempt/source-commit" "$seed/source-commit"
	if [[ $mode != legacy-compatibility ]]; then
		/usr/bin/python3 -B -I "$snapshot/privilege/lab/upgrade-fixture.py" copy-candidate "$candidate" "$candidate_sha" "$seed/current-candidate"
		/usr/bin/python3 -B -I "$snapshot/privilege/lab/upgrade-fixture.py" copy-approval "$approval" "$approval_sha" "$candidate_sha" "$seed/approval"
		install --mode 0600 "$snapshot/privilege/packaging/bootstrap-upgrade.py" "$seed/bootstrap-upgrade.py"
		printf '%s\n' "$approval_sha" >"$seed/approval-profile-sha256"
		printf '%s\n' "$generation" >"$seed/target-generation"
		printf '4294967296\n' >"$seed/data-size-bytes"
	fi
	install --directory --mode 0700 "$seed/legacy-fixture"
	install --mode 0600 "$fixture/inventory" "$fixture/capture.json" "$seed/legacy-fixture/"
	while IFS='|' read -r path _ presence _; do
		[[ $path == artifact=* && $presence == present ]] || continue
		install --mode 0600 "$fixture/${path#artifact=}" "$seed/legacy-fixture/${path#artifact=}"
	done <"$fixture/inventory"
	for path in upgrade-fixture.py upgrade-source-order.py install-image-fixture.py install-enroll-fixture.py activation-handoff-log.py; do
		install --mode 0600 "$snapshot/privilege/lab/$path" "$seed/$path"
	done
	install --mode 0600 "$snapshot/privilege/lab/upgrade-guest.sh" "$seed/direct-queued-guest.sh"
	install --mode 0600 "$snapshot/privilege/lab/install-enroll-guest.sh" "$seed/install-enroll-guest.sh"
	printf 'true\n' >"$seed/direct-queued-case"
	: >"$seed/omarchy-privilege-lab-direct-queued"
	printf 'instance-id: upgrade-%s\nlocal-hostname: omarchy-privilege-lab\n' "${attempt##*/}" >"$seed/meta-data"
	printf '#cloud-config\nssh_deletekeys: false\nssh_genkeytypes: []\n' >"$seed/user-data"
	direct_record_seed "$seed" "$attempt/seed-manifest.sha256"
	cp -- "$attempt/seed-manifest.sha256" "$seed/direct-queued-seed.sha256"
	xorriso -as mkisofs -quiet -volid cidata -joliet -rock -output "$attempt/seed.iso" "$seed" >"$attempt/iso.log" 2>&1
	"$qemu_img" create -q -f qcow2 -F qcow2 -b "$prepared/images/privilege-lab-overlay.qcow2" "$attempt/root.qcow2"
	"$qemu_img" create -q -f qcow2 -F raw -b "$prepared/images/privilege-lab-data.raw" "$attempt/data.qcow2"
	upgrade_resize_data_child "$mode" "$qemu_img" "$attempt" "$prepared/images/privilege-lab-data.raw" "$snapshot/privilege/lab/upgrade-fixture.py"
	# No host paths except disposable disks and a read-only public seed reach QEMU.
	upgrade_qemu_arguments "$attempt/root.qcow2" "$attempt/data.qcow2" "$attempt/seed.iso" "$attempt/serial.log" "$accelerator"
	printf '%s\0' "$qemu" "${direct_qemu_args[@]}" >"$attempt/qemu-argv.nul"
	sha256sum "$attempt/seed.iso" "$qemu" "$qemu_img" >"$attempt/host-tools-and-seed.sha256"
	(cd -- "$snapshot" && sha256sum --check --status "$attempt/source-inputs.sha256")
	direct_verify_seed "$seed" "$attempt/seed-manifest.sha256"
	/usr/bin/python3 -B -I "$snapshot/privilege/lab/upgrade-fixture.py" validate-fixture "$seed/legacy-fixture"
	sha256sum --check --status "$attempt/host-tools.sha256"
	(cd -- "$prepared/images" && sha256sum --check --status "$attempt/prepared-disks.sha256")
	direct_collection_status running 0
	# Only serial bytes are capped. QEMU disk overlays have no process-wide file limit.
	/usr/bin/python3 -B -I "$snapshot/privilege/lab/upgrade-fixture.py" collect-serial \
		"$attempt/serial.log" "$qemu" "${direct_qemu_args[@]}" \
		>"$attempt/collector.log" 2>"$attempt/qemu-stderr.log" || status=$?
	printf '%s\n' "$status" >"$attempt/qemu.exit"
	[[ $status == 0 ]]
	(cd -- "$snapshot" && sha256sum --check --status "$attempt/source-inputs.sha256")
	direct_verify_seed "$seed" "$attempt/seed-manifest.sha256"
	sha256sum --check --status "$attempt/host-tools-and-seed.sha256"
	(cd -- "$prepared/images" && sha256sum --check --status "$attempt/prepared-disks.sha256")
	sha256sum --check --status "$attempt/host-tools.sha256"
	[[ -z $(git --no-optional-locks -c core.fsmonitor=false -c core.hooksPath=/dev/null -C "$snapshot" status --porcelain --untracked-files=all -- . ':!privilege/native/build' ':!.privilege-build') ]]
	/usr/bin/python3 -B -I "$snapshot/privilege/lab/activation-handoff-log.py" decode "$attempt/serial.log" >"$attempt/guest-report.json"
	if [[ $mode == legacy-compatibility ]]; then
		direct_verify_report_case "$attempt/guest-report.json" legacy-compatibility
		/usr/bin/python3 -B -I "$snapshot/privilege/lab/upgrade-fixture.py" validate-report \
			"$attempt/guest-report.json" "$source_sha" \
			"$(sha256sum "$attempt/seed-manifest.sha256" | awk '{print $1}')" "$legacy_sha" "$candidate_sha"
	else
		if [[ $scenario == source-order ]]; then
			/usr/bin/python3 -B -I "$snapshot/privilege/lab/upgrade-source-order.py" validate-report \
				"$attempt/guest-report.json" "$source_sha" \
				"$(sha256sum "$attempt/seed-manifest.sha256" | awk '{print $1}')" "$candidate_sha" "$approval_sha"
		else
			/usr/bin/python3 -B -I "$snapshot/privilege/lab/upgrade-fixture.py" validate-full-report \
				"$attempt/guest-report.json" "$source_sha" \
				"$(sha256sum "$attempt/seed-manifest.sha256" | awk '{print $1}')" "$candidate_sha" "$scenario" "$approval_sha" "$seed/current-candidate"
		fi
	fi
	[[ $(rg -c 'OMARCHY_UPGRADE guest_exit=0' "$attempt/serial.log") == 1 ]]
	if rg -q 'OMARCHY_UPGRADE cleanup_failed=' "$attempt/serial.log"; then return 1; fi
	if [[ $initial_mode == disabled ]]; then upgrade_validate_disabled_state "$attempt/serial.log" "$generation"; fi
	direct_collection_status complete 0
	printf 'Collected unaccepted upgrade guest evidence: %s\n' "$attempt"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
	upgrade_host_main "$@"
fi
