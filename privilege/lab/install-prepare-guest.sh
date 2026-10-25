#!/usr/bin/env bash
# Guest-only acceptance of inactive root staging.  This never activates it.
set -Eeuo pipefail

emit() {
    printf 'OMARCHY_PRIVILEGE_LAB %s\n' "$1"
}

require_lab_guest() {
    test "$(cat /etc/omarchy-privilege-lab-guest 2>/dev/null)" = "omarchy-privilege-lab-v1" || {
        printf 'refusing to run outside the disposable privilege lab guest\n' >&2
        exit 69
    }
    test "$(cat /sys/class/dmi/id/product_name 2>/dev/null)" = "PrivilegeLab" || {
        printf 'refusing an unexpected guest DMI identity\n' >&2
        exit 69
    }
    test "$(cat /sys/class/dmi/id/product_serial 2>/dev/null)" = "omarchy-privilege-lab-v1" || {
        printf 'refusing an unexpected guest DMI serial\n' >&2
        exit 69
    }
    test "$(id -u)" = 0 || {
        printf 'refusing guest operations without root\n' >&2
        exit 69
    }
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

tree_sha256() {
    local directory=$1
    (
        cd -- "$directory"
        find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | awk '{print $1}'
    )
}

state_sha256() {
    local directory=$1
    if [[ ! -d $directory ]]; then
        printf '%064d\n' 0
        return
    fi
    tree_sha256 "$directory"
}

assert_no_live_installation() {
    test ! -e /usr/libexec/omarchy-privilege/install-root.py
    test ! -e /usr/libexec/omarchy-privilege/prepare-identity.py
    test ! -e /usr/libexec/omarchy-privilege/prepare-policy.py
    test ! -e /etc/omarchy-privilege
}

main() {
    local device mount source_hash seed_hash candidate_hash staged_hash before_staged after_staged
    local before_pam after_pam before_ssh after_ssh identity_first identity_second policy_output
    require_lab_guest
    test -f /var/lib/omarchy-privilege-lab-prepared
    test ! -e /sys/bus/usb/devices/usb1
    test -z "$(find /sys/class/net -mindepth 1 -maxdepth 1 ! -name lo -print -quit)"
    assert_no_live_installation
    before_pam=$(state_sha256 /etc/pam.d)
    before_ssh=$(state_sha256 /etc/ssh)
    install --directory --mode 0700 /var/lib/omarchy-privilege-staging
    test -z "$(find /var/lib/omarchy-privilege-staging -mindepth 1 -maxdepth 1 -print -quit)"

    device=$(seed_device) || {
        printf 'install-prepare seed is unavailable\n' >&2
        return 1
    }
    mount=/run/omarchy-privilege-lab-install-prepare-seed
    install --directory --mode 0700 "$mount"
    mount --read-only "$device" "$mount"
    test -f "$mount/omarchy-privilege-lab-install-prepare"
    (cd "$mount" && sha256sum --check --status install-prepare-seed.sha256)
    source_hash=$(sha256sum "$mount/install-prepare-guest.sh" | awk '{print $1}')
    test "$source_hash" = "$(sha256sum "$0" | awk '{print $1}')"
    seed_hash=$(sha256sum "$mount/install-prepare-seed.sha256" | awk '{print $1}')
    candidate_hash=$(awk '$2 == "candidate/manifest.json" { count++; value = $1 } END { if (count == 1) print value; else exit 1 }' "$mount/candidate-manifest.sha256")
    [[ $candidate_hash =~ ^[0-9a-f]{64}$ ]]
    test "$candidate_hash" = "$(sha256sum "$mount/candidate/manifest.json" | awk '{print $1}')"
    test ! -L "$mount/candidate"
    emit "install_prepare_source_manifest_sha256=$source_hash"
    emit "install_prepare_seed_manifest_sha256=$seed_hash"
    emit "install_prepare_candidate_manifest_sha256=$candidate_hash"

    cp -a "$mount/candidate" /run/omarchy-privilege-install-prepare-tampered
    printf 'tampered\n' >>/run/omarchy-privilege-install-prepare-tampered/root/install-root.py
    if /usr/bin/python3 -I "$mount/candidate/root/install-root.py" stage \
        --candidate /run/omarchy-privilege-install-prepare-tampered \
        --manifest-sha256 "$candidate_hash"; then
        return 1
    fi
    test ! -e "/var/lib/omarchy-privilege-staging/$candidate_hash"
    test -z "$(find /var/lib/omarchy-privilege-staging -mindepth 1 -maxdepth 1 -print -quit)"
    emit 'tampered_candidate_refused_no_publication passed'

    /usr/bin/python3 -I "$mount/candidate/root/install-root.py" check \
        --candidate "$mount/candidate" --manifest-sha256 "$candidate_hash"
    /usr/bin/python3 -I "$mount/candidate/root/install-root.py" stage \
        --candidate "$mount/candidate" --manifest-sha256 "$candidate_hash"
    test -d "/var/lib/omarchy-privilege-staging/$candidate_hash"
    test "$candidate_hash" = "$(sha256sum \
        "/var/lib/omarchy-privilege-staging/$candidate_hash/manifest.json" | awk '{print $1}')"
    staged_hash=$(tree_sha256 "/var/lib/omarchy-privilege-staging/$candidate_hash")
    before_staged=$staged_hash
    /usr/bin/python3 -I "$mount/candidate/root/install-root.py" check \
        --candidate "$mount/candidate" \
        --manifest-sha256 "$candidate_hash"
    after_staged=$(tree_sha256 "/var/lib/omarchy-privilege-staging/$candidate_hash")
    test "$before_staged" = "$after_staged"
    emit "staged_candidate_tree_sha256=$staged_hash"
    emit 'candidate_checked_and_staged_read_only passed'

    printf '%s\n' omarchy-main >/proc/sys/kernel/hostname
    identity_first=$(/usr/bin/python3 -I \
        "/var/lib/omarchy-privilege-staging/$candidate_hash/root/prepare-identity.py" main)
    identity_second=$(/usr/bin/python3 -I \
        "/var/lib/omarchy-privilege-staging/$candidate_hash/root/prepare-identity.py" main)
    test "$identity_first" = "$identity_second"
    test "${#identity_first}" -le 512
    printf '%s' "$identity_first" | grep -q '"machine_id":"main"'
    ! printf '%s' "$identity_first" | grep -Eq 'PRIVATE|BEGIN|broker_ed25519$'
    emit "identity_public_facts_sha256=$(printf '%s' "$identity_first" | sha256sum | awk '{print $1}')"
    emit 'software_ed25519_identity_is_public_and_idempotent passed'

    policy_output=/run/omarchy-privilege-install-prepare-policy.json
    /usr/bin/python3 -I \
        "/var/lib/omarchy-privilege-staging/$candidate_hash/root/prepare-policy.py" \
        collect --candidate-sha256 "$candidate_hash" --machine main >"$policy_output"
    grep -q '"state":"pending-review"' "$policy_output"
    test ! -e /var/lib/omarchy-privilege/policy.squashfs
    test ! -e /etc/omarchy-privilege/policy.enrollment
    test ! -e /etc/omarchy-privilege/policy.review
    emit "policy_pending_review_sha256=$(sha256sum "$policy_output" | awk '{print $1}')"
    emit 'policy_collection_is_pending_review_only passed'

    assert_no_live_installation
    after_pam=$(state_sha256 /etc/pam.d)
    after_ssh=$(state_sha256 /etc/ssh)
    test "$before_pam" = "$after_pam"
    test "$before_ssh" = "$after_ssh"
    emit 'no_live_install_pam_ssh_or_service_changes passed'
    emit 'guest_has_no_host_directory_usb_or_network passed'
    umount "$mount"
    emit 'install-prepare passed'
}

trap 'emit "install_prepare error line=$LINENO"; sync; systemctl poweroff' ERR
main
sync
systemctl poweroff
