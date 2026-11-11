#!/usr/bin/env bash
# Guest-only construction proof for a pending, never-activated policy image.
set -Eeuo pipefail

emit() {
    printf 'OMARCHY_PRIVILEGE_LAB %s\n' "$1"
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

guest_data_device() {
    local device=/dev/disk/by-id/virtio-omarchy-lab-data
    udevadm settle --timeout=30
    test -b "$device"
    udevadm info --query=property --name "$device" | grep -qx 'ID_SERIAL=omarchy-lab-data'
    readlink -f -- "$device"
}

tree_sha256() {
    (
        cd -- "$1"
        find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | awk '{print $1}'
    )
}

state_sha256() {
    [[ -d $1 ]] || { printf '%064d\n' 0; return; }
    tree_sha256 "$1"
}

assert_no_live_installation() {
    test ! -e /usr/libexec/omarchy-privilege/install-root.py
    test ! -e /usr/libexec/omarchy-privilege/build-policy-image.py
    test ! -e /etc/omarchy-privilege
    test ! -e /var/lib/omarchy-privilege/policy.squashfs
}

profile_value() {
    /usr/bin/python3 - "$1" "$2" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    document = json.load(stream)
value = document["profile"][sys.argv[2]]
if not isinstance(value, str):
    raise SystemExit(1)
print(value)
PY
}

main() {
    local device mount data_device data_mount staging_source source_hash seed_hash candidate_hash
    local before_pam after_pam before_ssh after_ssh fixture_script_sha fixture_source
    local fixture_review fixture_output policy_output frozen backup bad_review bad_review_hash
    local manifest profile_id image_digest verity_digest utility_verity_digest verity_measurement inspect_mount test_view generic_policy
    require_lab_guest
    test -f /var/lib/omarchy-privilege-lab-prepared
    test ! -e /sys/bus/usb/devices/usb1
    test -z "$(find /sys/class/net -mindepth 1 -maxdepth 1 ! -name lo -print -quit)"
    assert_no_live_installation
    before_pam=$(state_sha256 /etc/pam.d)
    before_ssh=$(state_sha256 /etc/ssh)

    device=$(seed_device)
    mount=/run/omarchy-privilege-lab-install-image-seed
    install --directory --mode 0700 "$mount"
    mount --read-only "$device" "$mount"
    test -f "$mount/omarchy-privilege-lab-install-image"
    (cd "$mount" && sha256sum --check --status install-image-seed.sha256)
    source_hash=$(sha256sum "$mount/install-image-guest.sh" | awk '{print $1}')
    test "$source_hash" = "$(sha256sum "$0" | awk '{print $1}')"
    seed_hash=$(sha256sum "$mount/install-image-seed.sha256" | awk '{print $1}')
    candidate_hash=$(awk '$2 == "candidate/manifest.json" { count++; value=$1 } END { if (count == 1) print value; else exit 1 }' "$mount/candidate-manifest.sha256")
    [[ $candidate_hash =~ ^[0-9a-f]{64}$ ]]
    test "$candidate_hash" = "$(sha256sum "$mount/candidate/manifest.json" | awk '{print $1}')"
    emit "install_image_source_manifest_sha256=$source_hash"
    emit "install_image_seed_manifest_sha256=$seed_hash"
    emit "install_image_candidate_manifest_sha256=$candidate_hash"

    data_device=$(guest_data_device)
    data_mount=/mnt/omarchy-privilege-lab-install-image-data
    staging_source="$data_mount/staging"
    install --directory --mode 0700 "$data_mount"
    mount "$data_device" "$data_mount"
    install --directory --mode 0700 "$staging_source" /var/lib/omarchy-privilege-staging
    test "$(findmnt --noheadings --target "$data_mount" --output SOURCE)" = "$data_device"
    mount --bind "$staging_source" /var/lib/omarchy-privilege-staging
    mountpoint -q /var/lib/omarchy-privilege-staging

    /usr/bin/python3 -I "$mount/candidate/root/install-root.py" check \
        --candidate "$mount/candidate" --manifest-sha256 "$candidate_hash"
    /usr/bin/python3 -I "$mount/candidate/root/install-root.py" stage \
        --candidate "$mount/candidate" --manifest-sha256 "$candidate_hash"
    test -d "/var/lib/omarchy-privilege-staging/$candidate_hash"

    fixture_script_sha=$(sha256sum "$mount/install-image-fixture.py" | awk '{print $1}')
    /usr/bin/python3 -I "$mount/install-image-fixture.py" install
    printf '%s\n' omarchy-main >/proc/sys/kernel/hostname
    policy_output=/run/omarchy-privilege-lab-install-image-inventory.json
    /usr/bin/python3 -I \
        "/var/lib/omarchy-privilege-staging/$candidate_hash/root/prepare-policy.py" \
        collect --candidate-sha256 "$candidate_hash" --machine main >"$policy_output"
    fixture_source=$(/usr/bin/python3 - "$policy_output" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    document = json.load(stream)
value = document.get("source_tree_sha256")
if not isinstance(value, str) or len(value) != 64:
    raise SystemExit(1)
print(value)
PY
)
    [[ $fixture_source =~ ^[0-9a-f]{64}$ ]]
    fixture_output=$(/usr/bin/python3 -I "$mount/install-image-fixture.py" \
        review --root /var/lib/omarchy-privilege-staging --source-sha256 "$fixture_source")
    fixture_review=$(printf '%s\n' "$fixture_output" | sed -n 's/.*review_sha256=\([0-9a-f]\{64\}\).*/\1/p')
    [[ $fixture_review =~ ^[0-9a-f]{64}$ ]]
    emit "install_image_fixture_script_sha256=$fixture_script_sha"
    emit "install_image_collected_source_sha256=$fixture_source"
    emit "install_image_fixture_review_sha256=$fixture_review"
    frozen="/var/lib/omarchy-privilege-staging/policy/main/$fixture_source"
    backup=/run/omarchy-privilege-lab-install-image-frozen
    cp -a "$frozen" "$backup"
    printf 'tampered\n' >>"$frozen/tree/1/50-omarchy-privilege-lab-true.rules"
    if /usr/bin/python3 -I "/var/lib/omarchy-privilege-staging/$candidate_hash/root/build-policy-image.py" \
        --candidate-sha256 "$candidate_hash" --source-sha256 "$fixture_source" \
        --review-sha256 "$fixture_review" --machine main; then
        return 1
    fi
    test ! -e "/var/lib/omarchy-privilege-staging/profiles/main/$fixture_source-$fixture_review/manifest.json"
    rm -rf -- "$frozen"
    cp -a "$backup" "$frozen"
    bad_review=$(sed 's/org.freedesktop.policykit.exec/org.example.unsupported/' \
        "/var/lib/omarchy-privilege-staging/policy-reviews/main/$fixture_review.json")
    bad_review_hash=$(printf '%s\n' "$bad_review" | sha256sum | awk '{print $1}')
    printf '%s\n' "$bad_review" >"/var/lib/omarchy-privilege-staging/policy-reviews/main/$bad_review_hash.json"
    chmod 0600 "/var/lib/omarchy-privilege-staging/policy-reviews/main/$bad_review_hash.json"
    if /usr/bin/python3 -I "/var/lib/omarchy-privilege-staging/$candidate_hash/root/build-policy-image.py" \
        --candidate-sha256 "$candidate_hash" --source-sha256 "$fixture_source" \
        --review-sha256 "$bad_review_hash" --machine main; then
        return 1
    fi
    test ! -e "/var/lib/omarchy-privilege-staging/profiles/main/$fixture_source-$bad_review_hash/manifest.json"
    emit 'tampered_inventory_and_unsupported_review_refused passed'

    /usr/bin/python3 -I "/var/lib/omarchy-privilege-staging/$candidate_hash/root/build-policy-image.py" \
        --candidate-sha256 "$candidate_hash" --source-sha256 "$fixture_source" \
        --review-sha256 "$fixture_review" --machine main >/run/omarchy-privilege-lab-install-image-manifest.json
    manifest="/var/lib/omarchy-privilege-staging/profiles/main/$fixture_source-$fixture_review/manifest.json"
    test -f "$manifest"
    cmp -- "$manifest" /run/omarchy-privilege-lab-install-image-manifest.json
    test "$fixture_source" = "$(profile_value "$manifest" source_tree_sha256)"
    test "$(stat -c '%a' "$(dirname "$manifest")/image-root/etc/polkit-1/actions")" = 755
    test "$(stat -c '%a' "$(dirname "$manifest")/image-root/etc/polkit-1/rules.d")" = 750
    generic_policy=$(grep -rl '<action id="org.freedesktop.policykit.exec">' "$frozen/tree" || true)
    test "$(printf '%s\n' "$generic_policy" | sed '/^$/d' | wc -l)" = 1
    grep -q '<allow_any>auth_admin</allow_any>' "$generic_policy"
    grep -q '<allow_inactive>auth_admin</allow_inactive>' "$generic_policy"
    grep -q '<allow_active>auth_admin</allow_active>' "$generic_policy"
    test "$(find "$frozen/tree/1" -type f -name '50-omarchy-privilege-lab-true.rules' | wc -l)" = 1
    grep -q '"/usr/bin/true"' "$frozen/tree/1/50-omarchy-privilege-lab-true.rules"
    inspect_mount=/run/omarchy-privilege-lab-install-image-view
    test_view=/run/omarchy-privilege-lab-install-image-testview
    install --directory --mode 0755 "$inspect_mount" "$test_view/actions" "$test_view/rules"
    mount --read-only --options loop "$(dirname "$manifest")/policy.squashfs" "$inspect_mount"
    mount --bind "$inspect_mount/etc/polkit-1/actions" "$test_view/actions"
    mount --bind "$inspect_mount/etc/polkit-1/rules.d" "$test_view/rules"
    runuser -u polkitd -- test -r "$test_view/rules/50-omarchy-privilege-lab-true.rules"
    emit 'reviewed_fixture_inventory_and_source_bound passed'
    emit 'generic_defaults_and_all_javascript_fixture_reviewed passed'

    image_digest=$(profile_value "$manifest" image_sha256)
    verity_digest=$(profile_value "$manifest" verity_sha256)
    profile_id=$(profile_value "$manifest" profile_id)
    test "$image_digest" = "$(sha256sum "$(dirname "$manifest")/policy.squashfs" | awk '{print $1}')"
    if ! verity_measurement=$(fsverity measure "$(dirname "$manifest")/policy.squashfs" 2>&1); then
        printf 'install-image fsverity-measure failed: %.512s\n' "$verity_measurement" >&2
        return 1
    fi
    printf 'install-image fsverity-measure output: %.512s\n' "$verity_measurement" >&2
    utility_verity_digest=$(printf '%s\n' "$verity_measurement" | sed -n 's/^sha256:\([0-9a-f]\{64\}\) .*/\1/p')
    [[ $utility_verity_digest =~ ^[0-9a-f]{64}$ ]]
    if [[ $verity_digest != "$utility_verity_digest" ]]; then
        printf 'install-image fsverity mismatch native=%s utility=%s\n' \
            "$verity_digest" "$utility_verity_digest" >&2
        return 1
    fi
    [[ $profile_id =~ ^[0-9a-f]{128}$ ]]
    emit "install_image_native_profile_id_sha256=$(printf '%s' "$profile_id" | sha256sum | awk '{print $1}')"
    emit "install_image_fsverity_measurement_sha256=$verity_digest"
    emit "install_image_manifest_sha256=$(sha256sum "$manifest" | awk '{print $1}')"
    emit 'real_squashfs_fsverity_and_native_profile_match passed'

    assert_no_live_installation
    after_pam=$(state_sha256 /etc/pam.d)
    after_ssh=$(state_sha256 /etc/ssh)
    test "$before_pam" = "$after_pam"
    test "$before_ssh" = "$after_ssh"
    emit 'pending_profile_not_activated_and_live_state_unchanged passed'
    emit 'guest_has_no_host_directory_usb_or_network passed'
    umount "$test_view/actions"
    umount "$test_view/rules"
    umount "$inspect_mount"
    umount /var/lib/omarchy-privilege-staging
    umount "$data_mount"
    umount "$mount"
    emit 'install-image passed'
}

trap 'emit "install_image error line=$LINENO"; sync; systemctl poweroff' ERR
main
sync
systemctl poweroff
