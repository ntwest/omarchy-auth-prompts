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
script_base64=$(base64 --wrap=0 "$lab/guest-run.sh")
cat >"$seed_dir/meta-data" <<'EOF'
instance-id: omarchy-privilege-lab-bootstrap-v1
local-hostname: omarchy-privilege-lab
EOF
cat >"$seed_dir/user-data" <<EOF
#cloud-config
write_files:
  - path: /usr/local/libexec/omarchy-privilege-lab-guest
    permissions: '0755'
    encoding: b64
    content: $script_base64
runcmd:
  - [ /usr/local/libexec/omarchy-privilege-lab-guest, bootstrap ]
EOF
seed="$build/seed/bootstrap.iso"
xorriso -as mkisofs -quiet -volid cidata -joliet -rock -output "$seed" "$seed_dir/meta-data" "$seed_dir/user-data"

serial="$build/serial/bootstrap.log"
: >"$serial"
accel=(-accel "tcg,thread=multi")
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    accel=(-accel kvm)
fi
timeout --foreground 600 qemu-system-x86_64 -machine q35 "${accel[@]}" -m 4096 -smp 2 -display none -monitor none -no-reboot -usb off -serial "file:$serial" -drive "file=$build/images/privilege-lab-overlay.qcow2,format=qcow2,if=virtio" -drive "file=$seed,format=raw,media=cdrom,readonly=on" -nic none

setuid=false
isolation=false
if grep -qx 'OMARCHY_PRIVILEGE_LAB real_setuid_transition passed' "$serial"; then setuid=true; fi
if grep -qx 'OMARCHY_PRIVILEGE_LAB no_host_directory_or_usb passed' "$serial"; then isolation=true; fi
passed=false
if [[ $setuid == true && $isolation == true ]]; then passed=true; fi
image_hash=$(sha256sum "$build/images/$(awk -F ' = ' '$1 == "filename" { print substr($2, 2, length($2)-2) }' "$lab/image.lock")" | awk '{print $1}')
source_hash=$(sha256sum "$lab/guest-run.sh" | awk '{print $1}')
qemu_hash=$(sha256sum "$(command -v qemu-system-x86_64)" | awk '{print $1}')
qemu_package_hash=$(sha256sum "$build/downloads/qemu-img-11.1.2-1-x86_64.pkg.tar.zst" | awk '{print $1}')
package_hash=$(awk -F= '/^OMARCHY_PRIVILEGE_LAB package_sha256=/{print $2; exit}' "$build/serial/prepare.log")
outcome=failed
if [[ $passed == true ]]; then outcome=passed; fi
printf '{"version":1,"passed":%s,"checks":{"real_setuid_transition":%s,"no_host_directory_or_usb":%s},"events":[{"phase":"bootstrap","request_id":"bootstrap-v1","outcome":"%s"}],"evidence":{"image_sha256":"%s","guest_source_sha256":"%s","qemu_sha256":"%s","qemu_package_sha256":"%s","polkit_package_sha256":"%s"}}\n' "$passed" "$setuid" "$isolation" "$outcome" "$image_hash" "$source_hash" "$qemu_hash" "$qemu_package_hash" "$package_hash" >"$build/reports/bootstrap.json"
if [[ $passed != true ]]; then
    printf 'bootstrap proof failed; inspect %s\n' "$serial" >&2
    exit 70
fi
