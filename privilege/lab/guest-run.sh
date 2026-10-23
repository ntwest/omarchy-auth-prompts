#!/usr/bin/env bash
# Guest-only setup and proof actions. This script never runs on the host.
set -euo pipefail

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
}

guest_data_device() {
    local data_device=/dev/disk/by-id/virtio-omarchy-lab-data
    require_lab_guest
    udevadm settle --timeout=30
    test -b "$data_device"
    printf '%s\n' "$data_device"
}

prepare() {
    package_dir=/var/lib/omarchy-privilege-lab-package
    package="$package_dir/polkit-127-3-x86_64.pkg.tar.zst"
    package_url="https://archive.archlinux.org/packages/p/polkit/polkit-127-3-x86_64.pkg.tar.zst"
    install --directory --mode 0700 "$package_dir"
    curl --fail --location --proto '=https' --tlsv1.2 --output "$package" "$package_url"
    curl --fail --location --proto '=https' --tlsv1.2 --output "$package.sig" "$package_url.sig"
    package_verify=$(pacman-key --verify "$package.sig" "$package" 2>&1) || {
        printf '%s\n' "$package_verify" >&2
        exit 65
    }
    printf '%s\n' "$package_verify"
    package_signer=$(printf '%s\n' "$package_verify" | sed -n 's/.*using EDDSA key \([0-9A-F]\{40\}\).*/\1/p')
    [[ $package_signer =~ ^[0-9A-F]{40}$ ]] || {
        printf 'guest package signature did not identify its signer\n' >&2
        exit 65
    }
    emit "package_source $package_url"
    emit "package_signature verified"
    emit "package_signer $package_signer"
    pacman --upgrade --noconfirm "$package"
    test "$(pacman -Q polkit | awk '{print $2}')" = "127-3"
    systemctl mask systemd-networkd-wait-online.service systemd-time-wait-sync.service
    emit "offline_waits masked"
    if ! id ntw >/dev/null 2>&1; then
        useradd --create-home --uid 1000 --groups wheel ntw
    fi
    test "$(id -u ntw)" = "1000"
    data_device=$(guest_data_device)
    mkfs.ext4 -F -q -O verity "$data_device"
    tune2fs -l "$data_device" | grep -Eq '^Filesystem features:.*\<verity\>'
    install --directory --mode 0755 /usr/local/libexec /etc/polkit-1/rules.d
    install --mode 0755 /dev/stdin /usr/local/libexec/omarchy-privilege-lab-id-u <<'EOF'
#!/usr/bin/env bash
exec /usr/bin/id -u
EOF
    install --mode 0644 /dev/stdin /etc/systemd/system/omarchy-privilege-lab-proof.service <<'EOF'
[Unit]
Description=Run the disposable privilege-lab proof from its read-only seed
After=dbus.service polkit.service
Wants=polkit.service

[Service]
Type=oneshot
ExecStart=/usr/local/libexec/omarchy-privilege-lab-guest bootstrap-from-seed
StandardOutput=journal+console
StandardError=journal+console

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable omarchy-privilege-lab-proof.service
    install --directory --mode 0755 /usr/share/polkit-1/actions
    install --mode 0644 /dev/stdin /usr/share/polkit-1/actions/org.omarchy.privilege-lab.id-u.policy <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN" "http://www.freedesktop.org/standards/PolicyKit/1.0/policyconfig.dtd">
<policyconfig>
  <action id="org.omarchy.privilege-lab.id-u">
    <description>Disposable privilege-lab UID check</description>
    <message>Disposable privilege-lab UID check</message>
    <defaults><allow_any>no</allow_any><allow_inactive>no</allow_inactive><allow_active>auth_admin</allow_active></defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/usr/local/libexec/omarchy-privilege-lab-id-u</annotate>
  </action>
</policyconfig>
EOF
    install --mode 0644 /dev/stdin /etc/polkit-1/rules.d/49-omarchy-privilege-lab.rules <<'EOF'
polkit.addRule(function(action, subject) {
    if (action.id == "org.omarchy.privilege-lab.id-u" && subject.user == "ntw") {
        return polkit.Result.YES;
    }
});
EOF
    sha256sum "$package" | awk '{print "OMARCHY_PRIVILEGE_LAB package_sha256=" $1}'
    sha256sum "$0" | awk '{print "OMARCHY_PRIVILEGE_LAB guest_source_sha256=" $1}'
    touch /var/lib/omarchy-privilege-lab-prepared
    emit "prepare passed"
}

bootstrap_from_seed() {
    local seed_device="" candidate label filesystem_type read_only
    local seed_mount=/run/omarchy-privilege-lab-seed
    require_lab_guest
    trap 'emit "proof_seed error line=$LINENO"' ERR
    emit "proof_seed begin"
    lsblk --paths --output NAME,TYPE,FSTYPE,LABEL,SERIAL >&2
    blkid >&2
    for candidate in /sys/block/*; do
        emit "proof_seed_sys_block ${candidate##*/}"
    done
    udevadm settle --timeout=30
    for candidate in /dev/sr*; do
        test -b "$candidate" || continue
        label=$(blkid --output value --match-tag LABEL "$candidate" || true)
        emit "proof_seed_candidate $candidate label=$label"
        if [[ $label == "cidata" ]]; then
            filesystem_type=$(blkid --output value --match-tag TYPE "$candidate" || true)
            read_only=$(blockdev --getro "$candidate" || true)
            if [[ $filesystem_type != iso9660 || $read_only != 1 ]]; then
                emit "proof_seed invalid_device device=$candidate type=$filesystem_type readonly=$read_only"
                trap - ERR
                return 1
            fi
            emit "proof_seed verified_device device=$candidate type=$filesystem_type readonly=$read_only"
            seed_device=$candidate
            break
        fi
    done
    if [[ -z $seed_device ]]; then
        emit "proof_seed no_cidata_device"
        trap - ERR
        return 0
    fi
    install --directory --mode 0700 "$seed_mount"
    if ! mount --read-only "$seed_device" "$seed_mount"; then
        emit "proof_seed mount_failed device=$seed_device"
        trap - ERR
        return 1
    fi
    if ! test -f "$seed_mount/omarchy-privilege-lab-bootstrap"; then
        emit "proof_seed marker_absent device=$seed_device"
        umount "$seed_mount"
        trap - ERR
        return 0
    fi
    umount "$seed_mount"
    emit "proof_seed detected"
    bootstrap
    sync
    systemctl poweroff
    trap - ERR
}

bootstrap() {
    test -f /var/lib/omarchy-privilege-lab-prepared
    busctl --system status org.freedesktop.PolicyKit1 >/dev/null
    requester_uid=$(runuser -u ntw -- /usr/bin/id -u)
    root_uid=$(runuser -u ntw -- /usr/bin/pkexec --disable-internal-agent /usr/local/libexec/omarchy-privilege-lab-id-u)
    test "$requester_uid" = "1000"
    test "$root_uid" = "0"
    emit "real_setuid_transition passed"
    data_device=$(guest_data_device)
    tune2fs -l "$data_device" | grep -Eq '^Filesystem features:.*\<verity\>'
    install --directory --mode 0700 /mnt/omarchy-privilege-lab-data
    mount "$data_device" /mnt/omarchy-privilege-lab-data
    verity_probe=$(mktemp /mnt/omarchy-privilege-lab-data/fs-verity-capable.XXXXXX)
    printf 'fs-verity capability probe\n' >"$verity_probe"
    python - "$verity_probe" <<'PY'
import fcntl
import os
import struct
import sys

FS_IOC_ENABLE_VERITY = 0x40806685
FS_VERITY_HASH_ALG_SHA256 = 1
filesystem_block_size = os.statvfs(os.path.dirname(sys.argv[1])).f_bsize
page_size = os.sysconf("SC_PAGESIZE")
if filesystem_block_size < 1024 or filesystem_block_size > page_size or filesystem_block_size & (filesystem_block_size - 1):
    raise OSError(f"unsupported fs-verity block size: {filesystem_block_size}")
print(f"OMARCHY_PRIVILEGE_LAB fsverity_block_size={filesystem_block_size} page_size={page_size}")
argument = struct.pack("=IIIIQIIQ11Q", 1, FS_VERITY_HASH_ALG_SHA256, filesystem_block_size, 0, 0, 0, 0, 0, *([0] * 11))
with open(sys.argv[1], "rb") as probe:
    fcntl.ioctl(probe.fileno(), FS_IOC_ENABLE_VERITY, argument)
PY
    umount /mnt/omarchy-privilege-lab-data
    emit "guest_fs_verity_capable passed"
    if findmnt --noheadings --raw --types 9p,virtiofs | grep -q .; then
        emit "no_host_directory_or_usb failed"
        return 1
    fi
    if find /sys/bus/usb/devices -mindepth 1 -maxdepth 1 -print -quit | grep -q .; then
        emit "no_host_directory_or_usb failed"
        return 1
    fi
    emit "no_host_directory_or_usb passed"
    emit "bootstrap passed"
}

case "${1:-}" in
    prepare|bootstrap)
        require_lab_guest
        "$1"
        sync
        systemctl poweroff
        ;;
    bootstrap-from-seed)
        require_lab_guest
        bootstrap_from_seed
        ;;
    *)
        printf 'usage: %s prepare|bootstrap\n' "$0" >&2
        exit 64
        ;;
esac
