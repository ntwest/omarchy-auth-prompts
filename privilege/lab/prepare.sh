#!/usr/bin/env bash
# Authenticate the immutable guest image, then prepare its disposable overlay.
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
lab="$repo/privilege/lab"
build="$repo/.privilege-build"
lock="$lab/image.lock"

make_private_dir() {
    install --directory --mode 0700 "$1"
    : >"$1/.nobackup"
    chmod 0600 "$1/.nobackup"
}

write_prepare_metadata() {
    local source_hash=$1 attempt=$2
    cat <<EOF
instance-id: omarchy-privilege-lab-prepare-$source_hash-$attempt
local-hostname: omarchy-privilege-lab
EOF
}

lock_value() {
    local key=$1 value
    value=$(awk -F ' = ' -v key="$key" '$1 == key { print $2 }' "$lock")
    if [[ $(printf '%s\n' "$value" | wc -l) -ne 1 || $value != \"*\" ]]; then
        printf 'invalid image.lock value for %s\n' "$key" >&2
        exit 65
    fi
    printf '%s\n' "${value:1:${#value}-2}"
}

require_tool() {
    if ! command -v "$1" >/dev/null; then
        printf 'missing required host tool: %s; install nothing automatically\n' "$1" >&2
        exit 69
    fi
}

make_private_dir "$build"
make_private_dir "$build/images"
make_private_dir "$build/seed"
make_private_dir "$build/serial"
make_private_dir "$build/tools"

for tool in base64 bsdtar gpg gpgv sha256sum timeout xorriso qemu-system-x86_64 curl; do
    require_tool "$tool"
done

filename=$(lock_value filename)
digest=$(lock_value sha256)
signature=$(lock_value signature)
keyring=$(lock_value keyring)
trust_anchor=$(lock_value trust_anchor)
trust_anchor_sha256=$(lock_value trust_anchor_sha256)
trust_anchor_primary=$(lock_value trust_anchor_primary)
signing_subkey=$(lock_value signing_subkey)
url=$(lock_value url)
signature_url=$(lock_value signature_url)
image="$build/images/$filename"
image_signature="$build/images/$signature"
qemu_package="$build/downloads/qemu-img-11.1.2-1-x86_64.pkg.tar.zst"
qemu_package_signature="$qemu_package.sig"
qemu_img="$build/tools/qemu-img-11.1.2-1/usr/bin/qemu-img"

if [[ ! -x $qemu_img ]]; then
    printf 'missing private qemu-img at %s; stage the official qemu-img 11.1.2-1 package there, not in the host system\n' "$qemu_img" >&2
    exit 69
fi
if [[ -L $qemu_img ]]; then
    printf 'private qemu-img must not be a symbolic link\n' >&2
    exit 65
fi
if [[ ! -r $keyring || -L $keyring ]]; then
    printf 'trusted Arch keyring is unavailable: %s\n' "$keyring" >&2
    exit 69
fi
anchor_path="$lab/$trust_anchor"
if [[ ! -r $anchor_path || -L $anchor_path ]]; then
    printf 'approved Arch Boxes trust anchor is unavailable: %s\n' "$anchor_path" >&2
    exit 69
fi
printf '%s  %s\n' "$trust_anchor_sha256" "$anchor_path" | sha256sum --check --status - || {
    printf 'approved Arch Boxes trust anchor digest verification failed\n' >&2
    exit 65
}
key_home="$build/tools/gnupg"
make_private_dir "$key_home"
binary_keyring="$build/tools/archlinux-binary.gpg"
gpg --no-options --homedir "$key_home" --batch --yes --dearmor --output "$binary_keyring" "$keyring"
image_key_home="$build/tools/arch-boxes-gnupg"
make_private_dir "$image_key_home"
image_keyring="$build/tools/arch-boxes-binary.gpg"
gpg --no-options --homedir "$image_key_home" --batch --yes --dearmor --output "$image_keyring" "$anchor_path"
anchor_primary=$(gpg --no-options --homedir "$image_key_home" --with-colons --show-keys "$anchor_path" | awk -F: '$1 == "fpr" { print $10; exit }')
if [[ $anchor_primary != "$trust_anchor_primary" ]]; then
    printf 'approved Arch Boxes trust anchor primary fingerprint mismatch\n' >&2
    exit 65
fi
if [[ ! -r $qemu_package || ! -r $qemu_package_signature || -L $qemu_package || -L $qemu_package_signature ]]; then
    printf 'missing signed private qemu-img 11.1.2-1 package inputs\n' >&2
    exit 69
fi
gpgv --homedir "$key_home" --keyring "$binary_keyring" "$qemu_package_signature" "$qemu_package" >/dev/null || {
    printf 'qemu-img package signature verification failed against the installed Arch keyring\n' >&2
    exit 65
}
package_qemu_hash=$(bsdtar -xOf "$qemu_package" usr/bin/qemu-img | sha256sum | awk '{print $1}')
actual_qemu_hash=$(sha256sum "$qemu_img" | awk '{print $1}')
if [[ $package_qemu_hash != "$actual_qemu_hash" ]]; then
    printf 'private qemu-img does not match the verified package member\n' >&2
    exit 65
fi

for source in "$filename" "$signature"; do
    staged="$build/downloads/$source"
    target="$build/images/$source"
    if [[ ! -e $target && -r $staged && ! -L $staged ]]; then
        cp --reflink=auto -- "$staged" "$target"
    fi
done
if [[ ! -r $image || ! -r $image_signature ]]; then
    if [[ ${OMARCHY_PRIVILEGE_LAB:-} != 1 ]]; then
        printf 'image inputs are absent; set OMARCHY_PRIVILEGE_LAB=1 only for an explicit private download\n' >&2
        exit 69
    fi
    curl --fail --location --proto '=https' --tlsv1.2 --output "$image" "$url"
    curl --fail --location --proto '=https' --tlsv1.2 --output "$image_signature" "$signature_url"
fi
printf '%s  %s\n' "$digest" "$image" | sha256sum --check --status - || {
    printf 'image digest verification failed\n' >&2
    exit 65
}
image_status=$(gpgv --homedir "$image_key_home" --status-fd 1 --keyring "$image_keyring" "$image_signature" "$image" 2>/dev/null) || {
    printf 'image signature verification failed against the approved Arch Boxes trust anchor\n' >&2
    exit 65
}
if ! printf '%s\n' "$image_status" | grep -Eq "^\[GNUPG:\] VALIDSIG ${signing_subkey} "; then
    printf 'image signature did not use the approved Arch Boxes signing subkey\n' >&2
    exit 65
fi
chmod 0400 "$image" "$image_signature"

overlay="$build/images/privilege-lab-overlay.qcow2"
data_disk="$build/images/privilege-lab-data.raw"
prepared_disks="$build/images/prepared-disks.sha256"
disk_digests() (
    cd -- "$build/images"
    test -f privilege-lab-overlay.qcow2 && test ! -L privilege-lab-overlay.qcow2
    test -f privilege-lab-data.raw && test ! -L privilege-lab-data.raw
    sha256sum -- privilege-lab-overlay.qcow2 privilege-lab-data.raw
)
guest_source_sha256=$(sha256sum "$lab/guest-run.sh" | awk '{print $1}')
if test -f "$build/serial/prepare.log" \
    && grep -q 'OMARCHY_PRIVILEGE_LAB prepare passed' "$build/serial/prepare.log" \
    && grep -q 'OMARCHY_PRIVILEGE_LAB package_source https://umea.archive.pkgbuild.com/packages/p/polkit/polkit-128-1-x86_64.pkg.tar.zst' "$build/serial/prepare.log" \
    && grep -q 'OMARCHY_PRIVILEGE_LAB package_signature verified' "$build/serial/prepare.log" \
    && grep -Eq 'OMARCHY_PRIVILEGE_LAB package_signer [0-9A-F]{40}' "$build/serial/prepare.log" \
    && grep -q 'OMARCHY_PRIVILEGE_LAB offline_waits masked' "$build/serial/prepare.log" \
    && grep -q 'OMARCHY_PRIVILEGE_LAB serial_getty masked' "$build/serial/prepare.log" \
    && grep -q "OMARCHY_PRIVILEGE_LAB guest_source_sha256=$guest_source_sha256" "$build/serial/prepare.log"; then
    if [[ ! -f $prepared_disks || -L $prepared_disks ]] ||
        ! cmp --silent -- "$prepared_disks" <(disk_digests); then
        printf 'prepared guest disks differ from their recorded clean baseline; rebuild them before proof\n' >&2
        exit 70
    fi
    if ! "$qemu_img" info --output=json "$overlay" | grep -q 'qcow2'; then
        printf 'disposable overlay is invalid\n' >&2
        exit 65
    fi
    exit 0
fi
if [[ -e $overlay || -L $overlay || -e $data_disk || -L $data_disk ||
      -e $prepared_disks || -L $prepared_disks ]]; then
    printf 'old prepared guest disks exist; move them aside before a fresh preparation\n' >&2
    exit 70
fi
"$qemu_img" create -f qcow2 -F qcow2 -b "$image" "$overlay" >/dev/null
"$qemu_img" create -f raw "$data_disk" 256M >/dev/null
if ! "$qemu_img" info --output=json "$overlay" | grep -q 'qcow2'; then
    printf 'disposable overlay is invalid\n' >&2
    exit 65
fi

prepare_seed="$build/seed/prepare.iso"
script_base64=$(base64 --wrap=0 "$lab/guest-run.sh")
seed_dir=$(mktemp --directory "$build/seed/prepare.XXXXXX")
trap 'rm -rf -- "$seed_dir"' EXIT
prepare_attempt=$(date --utc +%Y%m%dT%H%M%S%N)
write_prepare_metadata "$guest_source_sha256" "$prepare_attempt" >"$seed_dir/meta-data"
cat >"$seed_dir/user-data" <<EOF
#cloud-config
# QEMU user networking may deliver HTTPS while blocking NTP. Cloud-init's
# final stage must run before the guest can mask the offline wait units.
bootcmd:
  - [ systemctl, mask, --now, systemd-time-wait-sync.service ]
users:
  - name: ntw
    uid: 1000
    groups: wheel
    shell: /bin/bash
write_files:
  - path: /etc/omarchy-privilege-lab-guest
    permissions: '0644'
    content: omarchy-privilege-lab-v1
  - path: /usr/local/libexec/omarchy-privilege-lab-guest
    permissions: '0755'
    encoding: b64
    content: $script_base64
runcmd:
  - [ /usr/local/libexec/omarchy-privilege-lab-guest, prepare ]
EOF
xorriso -as mkisofs -quiet -volid cidata -joliet -rock -output "$prepare_seed" "$seed_dir/meta-data" "$seed_dir/user-data"

serial="$build/serial/prepare.log"
accel=(-accel "tcg,thread=multi")
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    accel=(-accel kvm)
fi
timeout --foreground 900 qemu-system-x86_64 -machine q35,usb=off -smbios type=1,manufacturer=Omarchy,product=PrivilegeLab,serial=omarchy-privilege-lab-v1 "${accel[@]}" -m 4096 -smp 2 -display none -monitor none -no-reboot -serial "file:$serial" -drive "file=$overlay,format=qcow2,if=none,id=lab_root" -device virtio-blk-pci,drive=lab_root,bootindex=0 -drive "file=$data_disk,format=raw,if=none,id=lab_data" -device virtio-blk-pci,drive=lab_data,serial=omarchy-lab-data -drive "file=$prepare_seed,format=raw,media=cdrom,readonly=on" -nic user
grep -q 'OMARCHY_PRIVILEGE_LAB prepare passed' "$serial" || {
    printf 'guest preparation did not complete; inspect %s\n' "$serial" >&2
    exit 70
}
grep -q 'OMARCHY_PRIVILEGE_LAB package_source https://umea.archive.pkgbuild.com/packages/p/polkit/polkit-128-1-x86_64.pkg.tar.zst' "$serial" || {
    printf 'guest package source evidence is missing\n' >&2
    exit 70
}
grep -q 'OMARCHY_PRIVILEGE_LAB package_signature verified' "$serial" || {
    printf 'guest package signature evidence is missing\n' >&2
    exit 70
}
grep -Eq 'OMARCHY_PRIVILEGE_LAB package_signer [0-9A-F]{40}' "$serial" || {
    printf 'guest package signer evidence is missing\n' >&2
    exit 70
}
grep -q 'OMARCHY_PRIVILEGE_LAB offline_waits masked' "$serial" || {
    printf 'guest offline wait masking evidence is missing\n' >&2
    exit 70
}
grep -q 'OMARCHY_PRIVILEGE_LAB serial_getty masked' "$serial" || {
    printf 'guest serial getty masking evidence is missing\n' >&2
    exit 70
}
grep -q "OMARCHY_PRIVILEGE_LAB guest_source_sha256=$guest_source_sha256" "$serial" || {
    printf 'guest source evidence is missing\n' >&2
    exit 70
}
prepared_disks_temp=$(mktemp "$build/images/prepared-disks.XXXXXXXX")
trap 'rm -rf -- "$seed_dir"; rm -f -- "$prepared_disks_temp"' EXIT
disk_digests >"$prepared_disks_temp"
chmod 0400 "$prepared_disks_temp"
mv -- "$prepared_disks_temp" "$prepared_disks"
