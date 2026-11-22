#!/usr/bin/env bash
# Guest-only acceptance of real initial activation and the following maintenance transition.
set -Eeuo pipefail

emit() { printf 'OMARCHY_PRIVILEGE_LAB %s\n' "$1"; }

activation_started=false

activation_diagnostics() {
    [[ $activation_started == true ]] || return 0
    local image=/var/lib/omarchy-privilege/policy/profile.squashfs
    local enrollment=/var/lib/omarchy-privilege/policy/policy.enrollment
    local review=/var/lib/omarchy-privilege/policy/policy.review
    emit "activation_mode=$(cat /var/lib/omarchy-privilege/mode 2>/dev/null || printf absent)"
    emit "activation_epoch=$(cat /var/lib/omarchy-privilege/profile-epoch 2>/dev/null || printf absent)"
    /usr/libexec/omarchy-privilege/policy-image-preparer inspect "$image" "$enrollment" "$review" \
        | sed -n '1,4p' \
        | while IFS= read -r line; do emit "activation_inspect=$line"; done || true
    /usr/libexec/omarchy-privilege/policy-image-preparer status \
        | while IFS= read -r line; do emit "activation_status=$line"; done || true
    findmnt --noheadings --output TARGET,SOURCE /run/omarchy-policy-image 2>/dev/null \
        | while IFS= read -r line; do emit "activation_mount=$line"; done || true
    emit "activation_mount_namespace=$(readlink /proc/1/ns/mnt 2>/dev/null || printf absent)"
    systemctl status --no-pager --lines=12 omarchy-privilege-broker.service 2>&1 \
        | sed -n '1,12p' | while IFS= read -r line; do emit "activation_broker_status=$line"; done || true
    journalctl --no-pager --output=cat --unit=omarchy-privilege-broker.service --unit=omarchy-privilege-seat.service --lines=16 2>&1 \
        | sed -n '1,16p' | while IFS= read -r line; do emit "activation_service_journal=$line"; done || true
}

require_lab_guest() {
    test "$(cat /etc/omarchy-privilege-lab-guest 2>/dev/null)" = omarchy-privilege-lab-v1
    test "$(cat /sys/class/dmi/id/product_name 2>/dev/null)" = PrivilegeLab
    test "$(cat /sys/class/dmi/id/product_serial 2>/dev/null)" = omarchy-privilege-lab-v1
    test "$(id -u)" = 0
}

seed_device() {
    local candidate label filesystem_type read_only
    for candidate in /dev/sr*; do
        test -b "$candidate" || continue
        label=$(blkid --output value --match-tag LABEL "$candidate" || true)
        [[ $label == cidata ]] || continue
        filesystem_type=$(blkid --output value --match-tag TYPE "$candidate" || true)
        read_only=$(blockdev --getro "$candidate" || true)
        [[ $filesystem_type == iso9660 && $read_only == 1 ]] || continue
        printf '%s\n' "$candidate"
        return 0
    done
    return 1
}

state_sha256() {
    local directory=$1
    [[ -d $directory ]] || { printf '%064d\n' 0; return; }
    (cd -- "$directory" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | awk '{print $1}')
}

prepare_enrollment() {
    local device mount source_hash seed_hash candidate_hash runtime
    device=$(seed_device)
    mount=/run/omarchy-privilege-lab-install-activate-source
    install --directory --mode 0700 "$mount"
    mount --read-only "$device" "$mount"
    (cd "$mount" && sha256sum --check --status install-activate-seed.sha256)
    source_hash=$(sha256sum "$mount/install-activate-guest.sh" | awk '{print $1}')
    test "$source_hash" = "$(sha256sum "$0" | awk '{print $1}')"
    seed_hash=$(sha256sum "$mount/install-activate-seed.sha256" | awk '{print $1}')
    candidate_hash=$(awk '$2 == "candidate/manifest.json" { count++; value=$1 } END { if (count == 1) print value; else exit 1 }' "$mount/candidate-manifest.sha256")
    test "$candidate_hash" = "$(sha256sum "$mount/candidate/manifest.json" | awk '{print $1}')"
    emit "install_activate_source_manifest_sha256=$source_hash"
    emit "install_activate_seed_manifest_sha256=$seed_hash"
    emit "install_activate_candidate_manifest_sha256=$candidate_hash"
    runtime=/run/omarchy-privilege-lab-enrollment-runtime.sh
    sed \
        -e 's/install-enroll-fixture.py/install-activate-fixture.py/g' \
        -e 's/install-enroll-seed.sha256/install-activate-seed.sha256/g' \
        -e 's@test "\$source_hash" = "\$(sha256sum "\$0" | awk '\''{print \$1}'\'')"@test "\$source_hash" = "\$(sha256sum "\$mount/install-enroll-guest.sh" | awk '\''{print \$1}'\'')"@' \
        -e 's@    umount /var/lib@    :@' \
        -e 's@    umount "\$data_mount"@    :@' \
        -e 's@    umount "\$mount"@    :@' \
        -e '/^trap /,$d' "$mount/install-enroll-guest.sh" >"$runtime"
    chmod 0700 "$runtime"
    umount "$mount"
    # shellcheck source=/run/omarchy-privilege-lab-enrollment-runtime.sh
    source "$runtime"
    main
    trap - RETURN
}

assert_broker_closed() {
    local status
    status=$(/usr/libexec/omarchy-privilege/broker-control.py --quiesce)
    test "$status" = '{"active_committed_jobs":0,"admission_closed":true,"scopes_closed":true}'
}

assert_fixture_route() {
    /usr/bin/python3 -B -I - <<'PY'
import json
from pathlib import Path
document = json.loads(Path('/etc/omarchy-privilege/public-enrollment-v2.json').read_text())
assert document['local_machine'] == 'main'
assert len(document['routes']) == 1
route = document['routes'][0]
assert (route['requester'], route['target'], route['seat'], route['host']['address']) == ('laptop', 'laptop', 'main', '127.0.0.1')
PY
}

assert_polkit_reads_host_directories() {
    local polkit_pid directory fstype
    local dropin=/run/systemd/system/polkit.service.d/50-omarchy-policy-snapshot.conf
    polkit_pid=$(systemctl show --value --property MainPID polkit.service)
    [[ $polkit_pid =~ ^[1-9][0-9]*$ ]]
    test ! -e "$dropin"
    for directory in \
        /etc/polkit-1/actions \
        /etc/polkit-1/rules.d \
        /run/polkit-1/actions \
        /run/polkit-1/rules.d \
        /usr/local/share/polkit-1/actions \
        /usr/local/share/polkit-1/rules.d \
        /usr/share/polkit-1/actions \
        /usr/share/polkit-1/rules.d
    do
        if [[ ! -e "$directory" ]]; then
            continue
        fi
        fstype=$(nsenter --target "$polkit_pid" --mount -- findmnt --noheadings --output FSTYPE --target "$directory" | tr -d '[:space:]')
        test -n "$fstype"
        test "$fstype" != squashfs
        test "$(stat -c '%d:%i' "$directory")" = "$(stat -c '%d:%i' "/proc/$polkit_pid/root$directory")"
    done
}

main() {
    local before_pam after_pam before_ssh after_ssh profile_id plan_sha manifest_hash
    require_lab_guest
    test -f /var/lib/omarchy-privilege-lab-prepared
    test ! -e /sys/bus/usb/devices/usb1
    test -z "$(find /sys/class/net -mindepth 1 -maxdepth 1 ! -name lo -print -quit)"
    before_pam=$(state_sha256 /etc/pam.d)
    before_ssh=$(state_sha256 /etc/ssh)
    prepare_enrollment
    assert_fixture_route
    plan_sha=$(sha256sum /var/lib/omarchy-privilege/enrollment-plan.json | awk '{print $1}')
    profile_id=$(/usr/bin/python3 -B -I - <<'PY'
import json
from pathlib import Path
print(json.loads(Path('/var/lib/omarchy-privilege/policy/profile-manifest.json').read_text())['profile']['profile_id'])
PY
)
    manifest_hash=$(sha256sum /var/lib/omarchy-privilege/policy/profile-manifest.json | awk '{print $1}')

    activation_started=true
    /usr/libexec/omarchy-privilege/install-root.py activate-profile
    test "$(cat /var/lib/omarchy-privilege/mode)" = enabled
    test "$(cat /var/lib/omarchy-privilege/profile-epoch)" = 1
    /usr/libexec/omarchy-privilege/policy-image-preparer status | grep -Fx "profile=active profile_id=$profile_id"
    systemctl is-active --quiet omarchy-privilege-broker.service
    systemctl is-active --quiet omarchy-privilege-seat.service
    test -e /run/omarchy-privilege/authority-instance-v1
    assert_polkit_reads_host_directories
    setpriv --reuid=1000 --regid=1000 --clear-groups -- test -r /etc/omarchy-privilege/public-enrollment-v2.json
    emit 'initial_activation_starts_broker_and_seat passed'
    activation_started=false

    assert_broker_closed
    emit 'root_broker_control_closed_with_zero_jobs passed'
    /usr/libexec/omarchy-privilege/install-root.py maintenance | grep -Fx '{"active_committed_jobs":0}'
    test "$(cat /var/lib/omarchy-privilege/mode)" = maintenance
    test "$(cat /var/lib/omarchy-privilege/profile-epoch)" = 2
    ! test -e /run/omarchy-privilege/authority-instance-v1
    systemctl is-active --quiet omarchy-privilege-broker.service
    ! systemctl is-active --quiet omarchy-privilege-seat.service
    ! test -e /run/systemd/system/polkit.service.d/50-omarchy-policy-snapshot.conf
    systemctl is-active --quiet polkit.service
    emit 'maintenance_stops_seat_and_preserves_broker passed'

    after_pam=$(state_sha256 /etc/pam.d)
    after_ssh=$(state_sha256 /etc/ssh)
    test "$before_pam" = "$after_pam"
    test "$before_ssh" = "$after_ssh"
    emit "install_activate_plan_sha256=$plan_sha"
    emit "install_activate_profile_id_sha256=$(printf '%s' "$profile_id" | sha256sum | awk '{print $1}')"
    emit "install_activate_profile_manifest_sha256=$manifest_hash"
    emit 'install-activate passed'
}

trap 'activation_diagnostics; emit "install_activate error line=$LINENO"; sync; systemctl poweroff' ERR
main
sync
systemctl poweroff
