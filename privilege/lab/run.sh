#!/usr/bin/env bash
# Boot one proof suite from a prepared disposable overlay with networking disabled.
set -euo pipefail

suite=${1:-bootstrap}
if [[ $suite != bootstrap ]]; then
    printf 'unsupported privilege lab suite: %s\n' "$suite" >&2
    exit 64
fi
if [[ ${OMARCHY_PRIVILEGE_LAB:-} != 1 ]]; then
    printf 'set OMARCHY_PRIVILEGE_LAB=1 to boot the disposable privilege lab\n' >&2
    exit 69
fi

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
lab="$repo/privilege/lab"
build="$repo/.privilege-build"
"$lab/prepare.sh"

make_private_dir() {
    install --directory --mode 0700 "$1"
    : >"$1/.nobackup"
    chmod 0600 "$1/.nobackup"
}

make_private_dir "$build/reports"
seed_dir=$(mktemp --directory "$build/seed/bootstrap.XXXXXX")
trap 'rm -rf -- "$seed_dir"' EXIT
cat >"$seed_dir/meta-data" <<'EOF'
instance-id: omarchy-privilege-lab-bootstrap-v4
local-hostname: omarchy-privilege-lab
EOF
cat >"$seed_dir/user-data" <<EOF
#cloud-config
{}
EOF
touch "$seed_dir/omarchy-privilege-lab-bootstrap"
seed="$build/seed/bootstrap.iso"
xorriso -as mkisofs -quiet -volid cidata -joliet -rock -output "$seed" "$seed_dir/meta-data" "$seed_dir/user-data" "$seed_dir/omarchy-privilege-lab-bootstrap"

serial="$build/serial/bootstrap.log"
: >"$serial"
accel=(-accel "tcg,thread=multi")
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    accel=(-accel kvm)
fi
timeout --foreground 600 qemu-system-x86_64 -machine q35,usb=off -smbios type=1,manufacturer=Omarchy,product=PrivilegeLab,serial=omarchy-privilege-lab-v1 "${accel[@]}" -m 4096 -smp 2 -display none -monitor none -no-reboot -serial "file:$serial" -drive "file=$build/images/privilege-lab-overlay.qcow2,format=qcow2,if=none,id=lab_root" -device virtio-blk-pci,drive=lab_root,bootindex=0 -drive "file=$build/images/privilege-lab-data.raw,format=raw,if=none,id=lab_data" -device virtio-blk-pci,drive=lab_data,serial=omarchy-lab-data -drive "file=$seed,format=raw,media=cdrom,readonly=on" -nic none

setuid=false
isolation=false
verity=false
if grep -q 'OMARCHY_PRIVILEGE_LAB real_setuid_transition passed' "$serial"; then setuid=true; fi
if grep -q 'OMARCHY_PRIVILEGE_LAB no_host_directory_or_usb passed' "$serial"; then isolation=true; fi
if grep -q 'OMARCHY_PRIVILEGE_LAB guest_fs_verity_capable passed' "$serial"; then verity=true; fi
passed=false
if [[ $setuid == true && $isolation == true && $verity == true ]]; then passed=true; fi
image_hash=$(sha256sum "$build/images/$(awk -F ' = ' '$1 == "filename" { print substr($2, 2, length($2)-2) }' "$lab/image.lock")" | awk '{print $1}')
source_hash=$(sha256sum "$lab/guest-run.sh" | awk '{print $1}')
qemu_hash=$(sha256sum "$(command -v qemu-system-x86_64)" | awk '{print $1}')
qemu_package_hash=$(sha256sum "$build/downloads/qemu-img-11.1.2-1-x86_64.pkg.tar.zst" | awk '{print $1}')
package_hash=$(sed -n 's/.*OMARCHY_PRIVILEGE_LAB package_sha256=\([0-9a-f]\{64\}\).*/\1/p' "$build/serial/prepare.log" | head -n 1)
package_signer=$(sed -n 's/.*OMARCHY_PRIVILEGE_LAB package_signer \([0-9A-F]\{40\}\).*/\1/p' "$build/serial/prepare.log" | head -n 1)
outcome=failed
if [[ $passed == true ]]; then outcome=passed; fi
printf '{"version":1,"passed":%s,"checks":{"real_setuid_transition":%s,"no_host_directory_or_usb":%s,"guest_fs_verity_capable":%s},"events":[{"phase":"bootstrap","request_id":"bootstrap-v1","outcome":"%s"}],"evidence":{"image_sha256":"%s","guest_source_sha256":"%s","qemu_sha256":"%s","qemu_package_sha256":"%s","polkit_package_sha256":"%s","polkit_package_source_url":"https://archive.archlinux.org/packages/p/polkit/polkit-127-3-x86_64.pkg.tar.zst","polkit_package_signature_status":"verified","polkit_package_signer":"%s"}}\n' "$passed" "$setuid" "$isolation" "$verity" "$outcome" "$image_hash" "$source_hash" "$qemu_hash" "$qemu_package_hash" "$package_hash" "$package_signer" >"$build/reports/bootstrap.json"
if [[ $passed != true ]]; then
    printf 'bootstrap proof failed; inspect %s\n' "$serial" >&2
    exit 70
fi
