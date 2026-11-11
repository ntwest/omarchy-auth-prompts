#!/usr/bin/env bash
# Dedicated one-shot native activation diagnostic. It never publishes acceptance.
set -Eeuo pipefail

emit() { printf 'OMARCHY_PRIVILEGE_LAB %s\n' "$1"; }

native_diagnostic_active=false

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

load_activation_helpers() {
    local device mount runtime
    device=$(seed_device)
    mount=/run/omarchy-privilege-lab-install-activate-diagnostic-source
    install --directory --mode 0700 "$mount"
    mount --read-only "$device" "$mount"
    (cd "$mount" && sha256sum --check --status install-activate-diagnostic-seed.sha256)
    runtime=/run/omarchy-privilege-lab-install-activate-runtime.sh
    sed \
        -e 's/install-activate-seed.sha256/install-activate-diagnostic-seed.sha256/g' \
        -e 's@test "\$source_hash" = "\$(sha256sum "\$0" | awk '\''{print \$1}'\'')"@test "\$source_hash" = "\$(sha256sum "\$mount/install-activate-guest.sh" | awk '\''{print \$1}'\'')"@' \
        -e '/^trap /,$d' "$mount/install-activate-guest.sh" >"$runtime"
    chmod 0700 "$runtime"
    umount "$mount"
    # shellcheck source=/run/omarchy-privilege-lab-install-activate-runtime.sh
    source "$runtime"
}

diagnostic_main() {
    local image enrollment review result status=0
    require_lab_guest
    load_activation_helpers
    prepare_enrollment
    trap - RETURN
    assert_fixture_route
    image=/var/lib/omarchy-privilege/policy/profile.squashfs
    enrollment=/var/lib/omarchy-privilege/policy/policy.enrollment
    review=/var/lib/omarchy-privilege/policy/policy.review
    set +e
    native_diagnostic_active=true
    result=$(env -i OMARCHY_PRIVILEGE_POLICY_DIAGNOSTIC=1 \
        /usr/libexec/omarchy-privilege/policy-image-preparer activate "$image" "$enrollment" "$review" 2>&1)
    status=$?
    native_diagnostic_active=false
    set -e
    printf '%s\n' "$result" | sed -n '1,8p' | while IFS= read -r line; do
        emit "activation_diagnostic_native=$line"
    done
    emit "activation_diagnostic_exit=$status"
    /usr/libexec/omarchy-privilege/policy-image-preparer inspect "$image" "$enrollment" "$review" 2>&1 \
        | sed -n '1,4p' | while IFS= read -r line; do emit "activation_diagnostic_inspect=$line"; done || true
    /usr/libexec/omarchy-privilege/policy-image-preparer status 2>&1 \
        | sed -n '1,4p' | while IFS= read -r line; do emit "activation_diagnostic_status=$line"; done || true
    emit "activation_diagnostic_mode=$(cat /var/lib/omarchy-privilege/mode 2>/dev/null || printf absent)"
    emit "activation_diagnostic_epoch=$(cat /var/lib/omarchy-privilege/profile-epoch 2>/dev/null || printf absent)"
    findmnt --noheadings --output TARGET,SOURCE /run/omarchy-policy-image 2>/dev/null \
        | while IFS= read -r line; do emit "activation_diagnostic_mount=$line"; done || true
    if [[ -f /run/omarchy-privilege/authority-instance-v1 ]]; then
        sed -n '1,16p' /run/omarchy-privilege/authority-instance-v1 \
            | while IFS= read -r line; do emit "activation_diagnostic_authority=$line"; done
    else
        emit 'activation_diagnostic_authority=absent'
    fi
    emit 'install-activate-diagnostic complete'
}

trap 'if [[ $native_diagnostic_active != true ]]; then emit "install_activate_diagnostic error line=$LINENO"; sync; systemctl poweroff; fi' ERR
diagnostic_main
sync
systemctl poweroff
