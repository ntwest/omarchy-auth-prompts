#!/usr/bin/env bash
# Guest-only proof of explicit disable followed by the enabled boot cleanup unit.
set -Eeuo pipefail

emit() { printf 'OMARCHY_PRIVILEGE_LAB %s\n' "$1"; }

require_lab_guest() {
    test "$(cat /etc/omarchy-privilege-lab-guest 2>/dev/null)" = omarchy-privilege-lab-v1
    test "$(cat /sys/class/dmi/id/product_name 2>/dev/null)" = PrivilegeLab
    test "$(cat /sys/class/dmi/id/product_serial 2>/dev/null)" = omarchy-privilege-lab-v1
    test "$(id -u)" = 0
}

require_isolated_guest() {
    test ! -e /sys/bus/usb/devices/usb1
    test -z "$(find /sys/class/net -mindepth 1 -maxdepth 1 ! -name lo -print -quit)"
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

write_postboot_verifier() {
    local verifier_unit=/etc/systemd/system/omarchy-privilege-lab-postboot-verify.service
    install --directory --mode 0755 /etc/systemd/system
    printf '%s\n' \
        '[Unit]' \
        'Description=Verify disposable privilege boot cleanup' \
        'Requires=omarchy-privilege-boot-disable.service' \
        'After=omarchy-privilege-boot-disable.service' \
        'RequiresMountsFor=/var/lib' \
        '' \
        '[Service]' \
        'Type=oneshot' \
        'User=root' \
        'StandardOutput=journal+console' \
        'ExecStart=/usr/local/libexec/omarchy-privilege-lab-install-disable --postboot' \
        '' \
        '[Install]' \
        'WantedBy=multi-user.target' >"$verifier_unit"
    chmod 0644 "$verifier_unit"
    systemctl daemon-reload
    systemctl enable omarchy-privilege-lab-postboot-verify.service
}

configure_persistent_var_lib() {
    local data_mount=/mnt/omarchy-privilege-lab-install-enroll-data
    local data_device=/dev/disk/by-id/virtio-omarchy-lab-data
    test -b "$data_device"
    test -d "$data_mount/var-lib"
    test "$(stat -c '%d:%i' /var/lib)" = "$(stat -c '%d:%i' "$data_mount/var-lib")"
    printf '%s\n' \
        "$data_device $data_mount auto defaults,nofail,x-systemd.device-timeout=30 0 2" \
        "$data_mount/var-lib /var/lib none bind,x-systemd.requires-mounts-for=$data_mount 0 0" \
        >/etc/fstab
    chmod 0644 /etc/fstab
}

record_stage1_boot_id() {
    local boot_id boot_hash record=/var/lib/omarchy-privilege-lab-install-disable-boot-id.sha256
    boot_id=$(cat /proc/sys/kernel/random/boot_id)
    [[ $boot_id =~ ^[0-9a-f-]{36}$ ]]
    boot_hash=$(printf '%s' "$boot_id" | sha256sum | awk '{print $1}')
    test ! -e "$record"
    (umask 077; printf '%s\n' "$boot_hash" >"$record")
    chmod 0600 "$record"
    test "$(stat -c '%a:%u:%g' "$record")" = 600:0:0
    emit "install_disable_stage1_boot_id_sha256=$boot_hash"
}

stage_production_wrapper() {
    local device mount release path wrapper_hash
    device=$(seed_device)
    mount=/run/omarchy-privilege-lab-install-disable-wrapper
    install --directory --mode 0700 "$mount"
    mount --read-only "$device" "$mount"
    (cd "$mount" && sha256sum --check --status install-disable-wrapper.sha256)
    wrapper_hash=$(sha256sum "$mount/install-disable-wrapper.sha256" | awk '{print $1}')
    release=/home/ntw/.local/share/omarchy-auth-prompts/releases/lab-wrapper
    install --directory --owner 1000 --group 1000 --mode 0755 \
        "$release/bin" "$release/lib"
    for path in pkexec-queued auth-turn; do
        install --owner 1000 --group 1000 --mode 0755 \
            "$mount/wrapper/bin/$path" "$release/bin/$path"
    done
    for path in "$mount"/wrapper/lib/*.py; do
        install --owner 1000 --group 1000 --mode 0644 "$path" "$release/lib/"
    done
    test "$(find "$release/lib" -type f -name '*.py' | wc -l)" -gt 0
    umount "$mount"
    emit "install_disable_wrapper_manifest_sha256=$wrapper_hash"
}

prepare_uid_runtime() {
    install --directory --owner 1000 --group 1000 --mode 0700 /run/user/1000
}

assert_production_wrapper_local_dispatch() {
    local expected actual expected_status actual_status wrapper
    wrapper=/home/ntw/.local/share/omarchy-auth-prompts/releases/lab-wrapper/bin/pkexec-queued
    prepare_uid_runtime
    set +e
    expected=$(/usr/bin/pkexec --version 2>&1)
    expected_status=$?
    actual=$(setpriv --reuid=1000 --regid=1000 --clear-groups -- \
        env -u OMARCHY_AUTH_PROMPTS_TEST -u OMARCHY_AUTH_PROMPTS_RUNTIME \
        -u OMARCHY_PRIVILEGE_TEST_ROUTER -u OMARCHY_PRIVILEGE_TEST_DISPATCHER \
        HOME=/home/ntw XDG_RUNTIME_DIR=/run/user/1000 PATH=/usr/bin:/bin \
        "$wrapper" --version 2>&1)
    actual_status=$?
    set -e
    test "$expected_status" -eq 0
    test "$actual_status" -eq 0
    test "$actual" = "$expected"
}

prepare_enrollment() {
    local device mount runtime
    device=$(seed_device)
    mount=/run/omarchy-privilege-lab-install-disable-source
    install --directory --mode 0700 "$mount"
    mount --read-only "$device" "$mount"
    (cd "$mount" && sha256sum --check --status install-disable-seed.sha256)
    runtime=/run/omarchy-privilege-lab-install-disable-runtime.sh
    sed \
        -e 's/install-activate-seed/install-disable-seed/g' \
        -e 's/install-activate-guest.sh/install-disable-guest.sh/g' \
        -e 's/install_activate/install_disable/g' \
        -e '/^main() {/,$d' "$mount/install-activate-guest.sh" >"$runtime"
    chmod 0700 "$runtime"
    bash -n "$runtime"
    grep -q '^prepare_enrollment() {' "$runtime"
    grep -q '^assert_fixture_route() {' "$runtime"
    grep -q '^assert_polkit_reads_host_directories() {' "$runtime"
    umount "$mount"
    # shellcheck source=/run/omarchy-privilege-lab-install-disable-runtime.sh
    source "$runtime"
    declare -F prepare_enrollment assert_fixture_route assert_polkit_reads_host_directories >/dev/null
    prepare_enrollment
    trap - RETURN
}

assert_rebound_enabled() {
    test "$(cat /var/lib/omarchy-privilege/mode)" = enabled
    systemctl is-active --quiet omarchy-privilege-broker.service
    systemctl is-active --quiet omarchy-privilege-seat.service
    test -e /run/omarchy-privilege/authority-instance-v1
    test ! -e /run/systemd/system/polkit.service.d/50-omarchy-policy-snapshot.conf
    test "$(stat -c '%a:%u:%g' /run/omarchy-privilege/authentication.lock)" = 600:0:0
    /usr/bin/python3 -B -I - <<'PY'
import hashlib
import json
from pathlib import Path

policy = json.loads(Path("/etc/omarchy-privilege/root-policy-v1.json").read_bytes())
boot = hashlib.sha256(Path("/proc/sys/kernel/random/boot_id").read_bytes()).hexdigest()
epoch = int(Path("/var/lib/omarchy-privilege/profile-epoch").read_text())
assert policy["boot_identity"] == boot, "policy is not bound to this boot"
assert policy["policy_generation"] == epoch, "policy generation is not the epoch"
PY
}

record_boot_hash() {
    local record=$1 boot_id boot_hash
    boot_id=$(cat /proc/sys/kernel/random/boot_id)
    [[ $boot_id =~ ^[0-9a-f-]{36}$ ]]
    boot_hash=$(printf '%s' "$boot_id" | sha256sum | awk '{print $1}')
    (umask 077; printf '%s\n' "$boot_hash" >"$record")
    printf '%s\n' "$boot_hash"
}

postboot_rebind_from_disabled() {
    local unit=/etc/systemd/system/omarchy-privilege-lab-postboot-verify.service
    printf '%s\n' omarchy-main >/proc/sys/kernel/hostname
    /usr/libexec/omarchy-privilege/install-root.py refresh
    assert_rebound_enabled
    emit 'postboot_rebind_from_disabled_enables passed'
    record_boot_hash /var/lib/omarchy-privilege-lab-install-disable-boot2-id.sha256 >/dev/null
    sed -i 's|--postboot$|--postboot-enabled-reboot|' "$unit"
    grep -q -- '--postboot-enabled-reboot$' "$unit"
    systemctl daemon-reload
    emit 'postboot_rebind_reboot_requested'
    sync
    systemctl reboot
}

postboot_enabled_reboot() {
    local previous current
    require_lab_guest
    require_isolated_guest
    previous=$(cat /var/lib/omarchy-privilege-lab-install-disable-boot2-id.sha256)
    current=$(record_boot_hash /var/lib/omarchy-privilege-lab-install-disable-boot3-id.sha256)
    test "$previous" != "$current"
    # The boot guard closes an enabled lifecycle on every boot; local root must still dispatch.
    test "$(cat /var/lib/omarchy-privilege/mode)" = maintenance
    ! systemctl is-active --quiet omarchy-privilege-broker.service
    ! systemctl is-active --quiet omarchy-privilege-seat.service
    assert_production_wrapper_local_dispatch
    emit 'postboot_enabled_reboot_guard_maintenance_keeps_local_dispatch passed'
    printf '%s\n' omarchy-main >/proc/sys/kernel/hostname
    /usr/libexec/omarchy-privilege/install-root.py refresh
    assert_rebound_enabled
    emit 'postboot_rebind_after_enabled_reboot passed'
    enabled_status=0
    enabled_output=$(setpriv --reuid=1000 --regid=1000 --clear-groups -- \
        env HOME=/home/ntw XDG_RUNTIME_DIR=/run/user/1000 PATH=/usr/bin:/bin \
        /home/ntw/.local/share/omarchy-auth-prompts/releases/lab-wrapper/bin/pkexec-queued --version 2>&1) \
        || enabled_status=$?
    emit "enabled_wrapper_status=$enabled_status"
    printf '%s\n' "$enabled_output" | head -5 | while IFS= read -r line; do emit "enabled_wrapper_output $line"; done
    emit "enabled_wrapper_cgroup $(cat /proc/self/cgroup)"
    refresh_after_policy_change
    sync
    systemctl poweroff
}

refresh_after_policy_change() {
    local before_source after_source epoch_before output
    # A package update that adds a polkit action changes the measured tree, like
    # omarchy-power-profiles-daemon did on main; refresh must rebuild and stay enabled.
    /usr/libexec/omarchy-privilege/policy-image-preparer status | grep -q '^profile=active '
    epoch_before=$(cat /var/lib/omarchy-privilege/profile-epoch)
    before_source=$(manifest_source)
    # The guest is enrolled as main; enrollment set the same hostname while collecting.
    printf '%s\n' omarchy-main >/proc/sys/kernel/hostname
    printf '%s\n' \
        '<?xml version="1.0" encoding="UTF-8"?>' \
        '<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN" "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">' \
        '<policyconfig><action id="org.omarchy.lab.refresh"><description>lab refresh</description><message>lab refresh</message>' \
        '<defaults><allow_any>no</allow_any><allow_inactive>no</allow_inactive><allow_active>auth_admin</allow_active></defaults></action></policyconfig>' \
        >/usr/share/polkit-1/actions/org.omarchy.lab.refresh.policy
    chmod 0644 /usr/share/polkit-1/actions/org.omarchy.lab.refresh.policy
    if /usr/libexec/omarchy-privilege/policy-image-preparer status; then
        printf '%s\n' 'changed policy sources still verify for active use' >&2
        return 1
    fi
    output=$(/usr/libexec/omarchy-privilege/install-root.py refresh)
    emit "refresh_changed_output $output"
    printf '%s\n' "$output" | grep -qxE 'refresh=enabled profile_changed=true generation=[0-9]+'
    assert_rebound_enabled
    after_source=$(manifest_source)
    test "$before_source" != "$after_source"
    test "$(cat /var/lib/omarchy-privilege/profile-epoch)" = "$epoch_before"
    emit 'postboot_refresh_rebuilds_profile_and_stays_enabled passed'
    output=$(/usr/libexec/omarchy-privilege/install-root.py refresh)
    emit "refresh_unchanged_output $output"
    printf '%s\n' "$output" | grep -qxE 'refresh=enabled profile_changed=false generation=[0-9]+'
    assert_rebound_enabled
    test "$(manifest_source)" = "$after_source"
    emit 'postboot_refresh_unchanged_is_a_no_op passed'
}

manifest_source() {
    /usr/bin/python3 -B -I -c 'import json; print(json.load(open("/var/lib/omarchy-privilege/policy/profile-manifest.json"))["source_tree_sha256"])'
}

postboot() {
    local previous_boot_hash current_boot_id current_boot_hash
    require_lab_guest
    require_isolated_guest
    test "$(cat /var/lib/omarchy-privilege/mode)" = disabled
    # A disabled lifecycle keeps its epoch across a reboot (stage one ended at 2).
    test "$(cat /var/lib/omarchy-privilege/profile-epoch)" = 2
    systemctl is-enabled --quiet omarchy-privilege-boot-disable.service
    ! systemctl is-active --quiet omarchy-privilege-broker.service
    ! systemctl is-active --quiet omarchy-privilege-seat.service
    systemctl is-active --quiet polkit.service
    ! test -e /run/systemd/system/polkit.service.d/50-omarchy-policy-snapshot.conf
    ! findmnt --target /run/omarchy-policy-image >/dev/null 2>&1
    setpriv --reuid=1000 --regid=1000 --clear-groups -- test -r /etc/omarchy-privilege/public-enrollment-v2.json
    assert_production_wrapper_local_dispatch
    previous_boot_hash=$(cat /var/lib/omarchy-privilege-lab-install-disable-boot-id.sha256)
    [[ $previous_boot_hash =~ ^[0-9a-f]{64}$ ]]
    current_boot_id=$(cat /proc/sys/kernel/random/boot_id)
    [[ $current_boot_id =~ ^[0-9a-f-]{36}$ ]]
    current_boot_hash=$(printf '%s' "$current_boot_id" | sha256sum | awk '{print $1}')
    test "$previous_boot_hash" != "$current_boot_hash"
    emit "install_disable_postboot_boot_id_sha256=$current_boot_hash"
    emit 'postboot_kernel_boot_id_differs passed'
    emit 'postboot_guard_keeps_disabled_and_services_manual passed'
    emit 'postboot_local_classification_for_uid1000 passed'
    emit 'guest_has_no_host_directory_usb_or_network passed'
    postboot_rebind_from_disabled
}

main() {
    local plan_sha profile_id manifest_hash
    require_lab_guest
    require_isolated_guest
    test -f /var/lib/omarchy-privilege-lab-prepared
    prepare_enrollment
    test "$(cat /etc/omarchy-privilege/installed)" = installed
    stage_production_wrapper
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
    systemctl is-enabled --quiet omarchy-privilege-boot-disable.service
    test -e /run/omarchy-privilege/authority-instance-v1
    assert_polkit_reads_host_directories
    emit 'initial_activation_starts_broker_and_seat passed'
    activation_started=false

    assert_broker_closed
    /usr/libexec/omarchy-privilege/install-root.py disable | grep -Fx '{"active_committed_jobs":0}'
    test "$(cat /var/lib/omarchy-privilege/mode)" = disabled
    test "$(cat /var/lib/omarchy-privilege/profile-epoch)" = 2
    test "$(cat /etc/omarchy-privilege/installed)" = installed
    systemctl is-enabled --quiet omarchy-privilege-boot-disable.service
    ! test -e /run/omarchy-privilege/authority-instance-v1
    systemctl is-active --quiet omarchy-privilege-broker.service
    ! systemctl is-active --quiet omarchy-privilege-seat.service
    ! test -e /run/systemd/system/polkit.service.d/50-omarchy-policy-snapshot.conf
    systemctl is-active --quiet polkit.service
    assert_production_wrapper_local_dispatch
    emit 'explicit_disable_closes_services_and_publishes_disabled passed'

    record_stage1_boot_id
    configure_persistent_var_lib
    write_postboot_verifier
    emit "install_disable_plan_sha256=$plan_sha"
    emit "install_disable_profile_id_sha256=$(printf '%s' "$profile_id" | sha256sum | awk '{print $1}')"
    emit "install_disable_profile_manifest_sha256=$manifest_hash"
    emit 'install-disable stage1 passed'
    sync
    systemctl reboot
}

if [[ ${1:-} == --postboot-enabled-reboot ]]; then
    trap 'emit "install_disable_postboot_enabled_reboot error line=$LINENO"; sync; systemctl poweroff' ERR
    postboot_enabled_reboot
    exit 0
fi

if [[ ${1:-} == --postboot ]]; then
    trap 'emit "install_disable_postboot error line=$LINENO"; sync; systemctl poweroff' ERR
    postboot
    exit 0
fi

failure_diagnostics() {
    local directory details
    if declare -F activation_diagnostics >/dev/null; then
        activation_diagnostics
    fi
    /usr/libexec/omarchy-privilege/policy-image-preparer measure-sources 2>&1 \
        | sed -n '1,2p' \
        | while IFS= read -r line; do emit "activation_measure_sources=$line"; done || true
    /usr/bin/python3 -B -I - <<'PY' 2>/dev/null | while IFS= read -r line; do
import json
from pathlib import Path

try:
    document = json.loads(Path('/var/lib/omarchy-privilege/policy/profile-manifest.json').read_text())
    source = document['profile']['source_tree_sha256']
    if isinstance(source, str):
        print(source)
except (KeyError, OSError, json.JSONDecodeError):
    pass
PY
        emit "activation_manifest_source_sha256=$line"
    done || true
    for directory in \
        /etc/polkit-1/actions /etc/polkit-1/rules.d \
        /run/polkit-1/actions /run/polkit-1/rules.d \
        /usr/local/share/polkit-1/actions /usr/local/share/polkit-1/rules.d \
        /usr/share/polkit-1/actions /usr/share/polkit-1/rules.d; do
        if details=$(stat -c '%a:%g' "$directory" 2>/dev/null); then
            emit "activation_source_directory=$directory:$details"
        else
            emit "activation_source_directory=$directory:absent"
        fi
    done
}

trap 'failure_diagnostics; emit "install_disable error line=$LINENO"; sync; systemctl poweroff' ERR
main
