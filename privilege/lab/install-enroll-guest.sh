#!/usr/bin/env bash
# Guest-only initial-enrollment acceptance.  This installs no host state.
set -Eeuo pipefail

emit() { printf 'OMARCHY_PRIVILEGE_LAB %s\n' "$1"; }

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

guest_data_device() {
    local device=/dev/disk/by-id/virtio-omarchy-lab-data
    udevadm settle --timeout=30
    test -b "$device"
    udevadm info --query=property --name "$device" | grep -qx 'ID_SERIAL=omarchy-lab-data'
    readlink -f -- "$device"
}

tree_sha256() {
    ( cd -- "$1" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | awk '{print $1}' )
}

state_sha256() {
    [[ -d $1 ]] || { printf '%064d\n' 0; return; }
    tree_sha256 "$1"
}

require_absent_live_state() {
    test ! -e /etc/omarchy-privilege
    test ! -e /var/lib/omarchy-privilege
    test ! -e /usr/libexec/omarchy-privilege/install-root.py
}

validate_staged_candidate() {
    local candidate_path=$1 manifest_sha256=$2 phase=$3
    /usr/bin/python3 -B -I "$candidate_path/root/install-root.py" check \
        --candidate "$candidate_path" --manifest-sha256 "$manifest_sha256"
    emit "install_enroll_candidate_immutable_phase=$phase"
}

prepare_guest_var_lib() {
    local data_mount=$1 guest_var_lib probe source target
    guest_var_lib="$data_mount/var-lib"
    install --directory --mode 0755 "$guest_var_lib"
    : >"$guest_var_lib/.nobackup"
    cp --archive --one-file-system /var/lib/. "$guest_var_lib/"
    mount --bind "$guest_var_lib" /var/lib
    probe=/var/lib/.omarchy-privilege-lab-hardlink-probe
    source="$probe/source"
    target="$probe/target"
    install --directory --mode 0700 "$probe"
    : >"$probe/.nobackup"
    printf 'guest-only-hard-link-probe\n' >"$source"
    ln "$source" "$target"
    test "$(stat -c '%d:%i' "$source")" = "$(stat -c '%d:%i' "$target")"
    emit 'guest_var_lib_hardlink_probe passed'
}

profile_value() {
    /usr/bin/python3 - "$1" "$2" <<'PY'
import json
import sys
with open(sys.argv[1], encoding="utf-8") as stream:
    value = json.load(stream)["profile"][sys.argv[2]]
if not isinstance(value, str):
    raise SystemExit(1)
print(value)
PY
}

main() {
    local device mount data_device data_mount staging_source candidate_hash source_hash seed_hash
    local before_pam after_pam before_ssh after_ssh old_hostname plan_sha profile_dir manifest
    local fixture_source fixture_review fixture_output image profile_id installed_tree before_repeat
    require_lab_guest
    test -f /var/lib/omarchy-privilege-lab-prepared
    test ! -e /sys/bus/usb/devices/usb1
    test -z "$(find /sys/class/net -mindepth 1 -maxdepth 1 ! -name lo -print -quit)"
    require_absent_live_state
    before_pam=$(state_sha256 /etc/pam.d)
    before_ssh=$(state_sha256 /etc/ssh)

    device=$(seed_device)
    mount=/run/omarchy-privilege-lab-install-enroll-seed
    install --directory --mode 0700 "$mount"
    mount --read-only "$device" "$mount"
    (cd "$mount" && sha256sum --check --status install-enroll-seed.sha256)
    source_hash=$(sha256sum "$mount/install-enroll-guest.sh" | awk '{print $1}')
    test "$source_hash" = "$(sha256sum "$0" | awk '{print $1}')"
    seed_hash=$(sha256sum "$mount/install-enroll-seed.sha256" | awk '{print $1}')
    candidate_hash=$(awk '$2 == "candidate/manifest.json" { count++; value=$1 } END { if (count == 1) print value; else exit 1 }' "$mount/candidate-manifest.sha256")
    test "$candidate_hash" = "$(sha256sum "$mount/candidate/manifest.json" | awk '{print $1}')"
    emit "install_enroll_source_manifest_sha256=$source_hash"
    emit "install_enroll_seed_manifest_sha256=$seed_hash"
    emit "install_enroll_candidate_manifest_sha256=$candidate_hash"

    data_device=$(guest_data_device)
    data_mount=/mnt/omarchy-privilege-lab-install-enroll-data
    install --directory --mode 0700 "$data_mount"
    mount "$data_device" "$data_mount"
    prepare_guest_var_lib "$data_mount"
    install --directory --mode 0700 /var/lib/omarchy-privilege-staging
    /usr/bin/python3 -B -I "$mount/candidate/root/install-root.py" check --candidate "$mount/candidate" --manifest-sha256 "$candidate_hash"
    /usr/bin/python3 -B -I "$mount/candidate/root/install-root.py" stage --candidate "$mount/candidate" --manifest-sha256 "$candidate_hash"
    validate_staged_candidate "/var/lib/omarchy-privilege-staging/$candidate_hash" "$candidate_hash" staged

    /usr/bin/python3 -I "$mount/install-image-fixture.py" install
    validate_staged_candidate "/var/lib/omarchy-privilege-staging/$candidate_hash" "$candidate_hash" fixture-installed
    old_hostname=$(cat /proc/sys/kernel/hostname)
    trap 'printf "%s\n" "$old_hostname" >/proc/sys/kernel/hostname' RETURN
    printf '%s\n' omarchy-main >/proc/sys/kernel/hostname
    /usr/bin/python3 -B -I "/var/lib/omarchy-privilege-staging/$candidate_hash/root/prepare-policy.py" \
        collect-preview --candidate-sha256 "$candidate_hash" --machine main >/run/omarchy-privilege-lab-install-enroll-inventory.json
    validate_staged_candidate "/var/lib/omarchy-privilege-staging/$candidate_hash" "$candidate_hash" inventory-collected
    fixture_source=$(/usr/bin/python3 - /run/omarchy-privilege-lab-install-enroll-inventory.json <<'PY'
import json
import sys
with open(sys.argv[1], encoding="utf-8") as stream:
    value = json.load(stream)["source_tree_sha256"]
if not isinstance(value, str) or len(value) != 64:
    raise SystemExit(1)
print(value)
PY
)
    fixture_output=$(/usr/bin/python3 -I "$mount/install-image-fixture.py" review --root /var/lib/omarchy-privilege-staging --source-sha256 "$fixture_source")
    fixture_review=$(printf '%s\n' "$fixture_output" | sed -n 's/.*review_sha256=\([0-9a-f]\{64\}\).*/\1/p')
    validate_staged_candidate "/var/lib/omarchy-privilege-staging/$candidate_hash" "$candidate_hash" inventory-reviewed
    /usr/bin/python3 -B -I "/var/lib/omarchy-privilege-staging/$candidate_hash/root/build-policy-image.py" \
        --source-preview --candidate-sha256 "$candidate_hash" --source-sha256 "$fixture_source" --review-sha256 "$fixture_review" --machine main >/run/omarchy-privilege-lab-install-enroll-profile.json
    validate_staged_candidate "/var/lib/omarchy-privilege-staging/$candidate_hash" "$candidate_hash" profile-built
    profile_dir="/var/lib/omarchy-privilege-staging/profiles/main/$fixture_source-$fixture_review"
    manifest="$profile_dir/manifest.json"
    test -f "$manifest"
    plan_sha=$(/usr/bin/python3 -B -I "$mount/install-enroll-fixture.py" "$candidate_hash" "$profile_dir")
    [[ $plan_sha =~ ^[0-9a-f]{64}$ ]]
    validate_staged_candidate "/var/lib/omarchy-privilege-staging/$candidate_hash" "$candidate_hash" plan-rendered
    emit "install_enroll_plan_sha256=$plan_sha"

    if /usr/bin/python3 -B -I "/var/lib/omarchy-privilege-staging/$candidate_hash/root/install-root.py" enroll \
        --candidate-sha256 "$(printf '0%.0s' {1..64})" --plan-sha256 "$plan_sha" --machine main; then
        return 1
    fi
    require_absent_live_state
    emit 'bad_candidate_hash_refused_without_publication passed'

    "/var/lib/omarchy-privilege-staging/$candidate_hash/native/privilege-policy-check" \
        <"/var/lib/omarchy-privilege-staging/enrollment/main/$plan_sha/root-policy-v1.json" | grep -qx 'policy=verified'
    /usr/bin/python3 -B -I "/var/lib/omarchy-privilege-staging/$candidate_hash/root/install-root.py" enroll \
        --candidate-sha256 "$candidate_hash" --plan-sha256 "$plan_sha" --machine main
    test "$(cat /var/lib/omarchy-privilege/mode)" = maintenance
    test "$(cat /var/lib/omarchy-privilege/profile-epoch)" = 1
    test "$(cat /etc/omarchy-privilege/administrator-enrollment-v1)" = $'version=1\nuid=1000'
    cmp "/var/lib/omarchy-privilege-staging/enrollment/main/$plan_sha/public-enrollment-v2.json" /etc/omarchy-privilege/public-enrollment-v2.json
    cmp "/var/lib/omarchy-privilege-staging/enrollment/main/$plan_sha/root-policy-v1.json" /etc/omarchy-privilege/root-policy-v1.json
    /usr/bin/ssh-keygen -y -f /etc/omarchy-privilege/handles/0406 >/run/omarchy-privilege-lab-owner-0406.pub
    /usr/bin/ssh-keygen -y -f /etc/omarchy-privilege/handles/0407 >/run/omarchy-privilege-lab-owner-0407.pub
    test "$(stat -c '%a:%u:%g' /etc/omarchy-privilege/handles/0406)" = 600:0:0
    test "$(stat -c '%a:%u:%g' /var/lib/omarchy-privilege/identity/target-broker-ed25519)" = 600:0:0
    image="$profile_dir/policy.squashfs"
    installed=/var/lib/omarchy-privilege/policy/profile.squashfs
    test "$(stat -c '%d:%i' "$image")" = "$(stat -c '%d:%i' "$installed")"
    profile_id=$(profile_value "$manifest" profile_id)
    test "$(profile_value /var/lib/omarchy-privilege/policy/profile-manifest.json profile_id)" = "$profile_id"
    setpriv --reuid=1000 --regid=1000 --clear-groups -- test -r /etc/omarchy-privilege/public-enrollment-v2.json
    if setpriv --reuid=1000 --regid=1000 --clear-groups -- test -r /etc/omarchy-privilege/handles/0406; then return 1; fi
    emit 'fixed_paths_bound_private_and_profile_verity_preserved passed'

    before_repeat=$(tree_sha256 /var/lib/omarchy-privilege)
    if /usr/bin/python3 -B -I "/var/lib/omarchy-privilege-staging/$candidate_hash/root/install-root.py" enroll \
        --candidate-sha256 "$candidate_hash" --plan-sha256 "$plan_sha" --machine main; then
        return 1
    fi
    test "$before_repeat" = "$(tree_sha256 /var/lib/omarchy-privilege)"
    emit 'no_overwrite_and_maintenance_until_activation passed'

    after_pam=$(state_sha256 /etc/pam.d)
    after_ssh=$(state_sha256 /etc/ssh)
    test "$before_pam" = "$after_pam"
    test "$before_ssh" = "$after_ssh"
    ! systemctl is-active --quiet omarchy-privilege-broker.service
    ! systemctl is-active --quiet omarchy-privilege-seat.service
    emit 'no_pam_ssh_or_service_activation passed'
    emit 'guest_has_no_host_directory_usb_or_network passed'
    emit "install_enroll_profile_id_sha256=$(printf '%s' "$profile_id" | sha256sum | awk '{print $1}')"
    emit "install_enroll_profile_manifest_sha256=$(sha256sum "$manifest" | awk '{print $1}')"
    emit 'install-enroll passed'
    umount /var/lib
    umount "$data_mount"
    umount "$mount"
}

trap 'emit "install_enroll error line=$LINENO"; sync; systemctl poweroff' ERR
main
sync
systemctl poweroff
