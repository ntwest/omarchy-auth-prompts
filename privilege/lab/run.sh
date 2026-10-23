#!/usr/bin/env bash
# Boot one proof suite from a prepared disposable overlay with networking disabled.
set -euo pipefail

suite=${1:-bootstrap}
if [[ $suite != bootstrap && $suite != policy && $suite != crypto ]]; then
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
# shellcheck source=privilege/lab/provenance.sh
source "$lab/provenance.sh"

make_private_dir() {
    install --directory --mode 0700 "$1"
    : >"$1/.nobackup"
    chmod 0600 "$1/.nobackup"
}

make_private_dir "$build/reports"
rm -f -- "$build/reports/$suite.json"
if [[ $suite == policy ]]; then
    rm -f -- "$build/reports/policy-inputs.sha256" "$build/reports/policy-seed.sha256"
fi
make_private_dir "$build/seed"
seed_dir=$(mktemp --directory "$build/seed/$suite.XXXXXX")
trap 'rm -rf -- "$seed_dir"' EXIT
if [[ $suite == policy ]]; then
    input_manifest="$seed_dir/policy-inputs.sha256"
    policy_record_inputs "$repo" "$input_manifest"
    chmod 0400 "$input_manifest"
    input_hash=$(sha256sum "$input_manifest" | awk '{print $1}')
    readonly input_hash
fi
"$lab/prepare.sh"
source_hash=$(sha256sum "$lab/guest-run.sh" | awk '{print $1}')
grep -q "OMARCHY_PRIVILEGE_LAB guest_source_sha256=$source_hash" "$build/serial/prepare.log" || {
    printf 'guest source changed during preparation; refusing stale proof\n' >&2
    exit 70
}
if [[ $suite == policy ]]; then
    policy_verify_inputs "$repo" "$input_manifest" && test "$input_hash" = "$(sha256sum "$input_manifest" | awk '{print $1}')" || {
        printf 'policy input changed during preparation; refusing stale proof\n' >&2
        exit 70
    }
fi
cat >"$seed_dir/meta-data" <<'EOF'
instance-id: omarchy-privilege-lab-$suite-v1
local-hostname: omarchy-privilege-lab
EOF
cat >"$seed_dir/user-data" <<EOF
#cloud-config
{}
EOF
if [[ $suite == crypto ]]; then
    crypto_source="$repo/.seat-agent-build/upstream/openssh-10.6p1"
    crypto_digest=$(cd "$crypto_source" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum)
    test "${crypto_digest%% *}" = 47f321096c6163850d5b0827810b8cde8f98e2ab16f329503f8f18959e02f07e
    test -z "$(find "$crypto_source" -type l -print -quit)"
    install --directory --mode 0700 "$seed_dir/crypto/repository/privilege" \
        "$seed_dir/crypto/repository/tests" "$seed_dir/crypto/repository/lib"
    cp -a "$repo/privilege/crypto" "$seed_dir/crypto/repository/privilege/crypto"
    cp -- "$repo/privilege/protocol-v1.json" "$seed_dir/crypto/repository/privilege/"
    cp -- "$repo/tests/test_privilege_protocol.py" "$repo/tests/test_privilege_crypto.py" \
        "$seed_dir/crypto/repository/tests/"
    cp -a "$repo/tests/fixtures" "$seed_dir/crypto/repository/tests/fixtures"
    cp -- "$repo/lib/privilege_protocol.py" "$seed_dir/crypto/repository/lib/"
    cp -a "$crypto_source" "$seed_dir/crypto/openssh-10.6p1"
fi
if [[ $suite == policy ]]; then
    policy_suite="$repo/.privilege-build/native/privilege_policy_suite"
    test -x "$policy_suite"
    cp -- "$policy_suite" "$seed_dir/policy-suite"
    cp -- "$build/native/privilege_pending_auth_agent" "$seed_dir/pending-auth-agent"
    cp -- "$lab/policy-transition" "$seed_dir/policy-transition"
    cp -- "$lab/guest-run.sh" "$seed_dir/guest-run.sh"
    cmp -- "$policy_suite" "$seed_dir/policy-suite"
    cmp -- "$build/native/privilege_pending_auth_agent" "$seed_dir/pending-auth-agent"
    cmp -- "$lab/policy-transition" "$seed_dir/policy-transition"
    cmp -- "$lab/guest-run.sh" "$seed_dir/guest-run.sh"
    policy_verify_inputs "$repo" "$input_manifest" && test "$input_hash" = "$(sha256sum "$input_manifest" | awk '{print $1}')" || {
        printf 'policy input changed while staging seed; refusing stale proof\n' >&2
        exit 70
    }
    policy_record_seed "$seed_dir" "$seed_dir/policy-seed.sha256"
    policy_verify_seed "$seed_dir" "$seed_dir/policy-seed.sha256"
    cp -- "$input_manifest" "$seed_dir/policy-source.sha256"
    cmp -- "$input_manifest" "$seed_dir/policy-source.sha256"
    seed_manifest_hash=$(sha256sum "$seed_dir/policy-seed.sha256" | awk '{print $1}')
fi
touch "$seed_dir/omarchy-privilege-lab-$suite"
seed="$build/seed/$suite.iso"
if [[ $suite == crypto ]]; then
    xorriso -as mkisofs -quiet -volid cidata -joliet -rock -output "$seed" "$seed_dir/meta-data" \
        "$seed_dir/user-data" "$seed_dir/crypto" "$seed_dir/omarchy-privilege-lab-$suite"
else
    policy_inputs=()
    if [[ $suite == policy ]]; then
        policy_inputs=("$seed_dir/policy-suite" "$seed_dir/policy-transition" "$seed_dir/pending-auth-agent" "$seed_dir/guest-run.sh" "$seed_dir/policy-source.sha256" "$seed_dir/policy-seed.sha256")
    fi
    xorriso -as mkisofs -quiet -volid cidata -joliet -rock -output "$seed" "$seed_dir/meta-data" \
        "$seed_dir/user-data" "${policy_inputs[@]}" "$seed_dir/omarchy-privilege-lab-$suite"
fi
if [[ $suite == policy ]]; then
    seed_iso_hash=$(sha256sum "$seed" | awk '{print $1}')
    policy_verify_inputs "$repo" "$input_manifest" && test "$input_hash" = "$(sha256sum "$input_manifest" | awk '{print $1}')" || {
        printf 'policy input changed before guest boot; refusing stale proof\n' >&2
        exit 70
    }
fi

serial="$build/serial/$suite.log"
: >"$serial"
accel=(-accel "tcg,thread=multi")
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    accel=(-accel kvm)
fi
boot_proof() {
    local serial=$1
    timeout --foreground 600 qemu-system-x86_64 -machine q35,usb=off -smbios type=1,manufacturer=Omarchy,product=PrivilegeLab,serial=omarchy-privilege-lab-v1 "${accel[@]}" -m 4096 -smp 2 -display none -monitor none -no-reboot -serial "file:$serial" -drive "file=$build/images/privilege-lab-overlay.qcow2,format=qcow2,if=none,id=lab_root" -device virtio-blk-pci,drive=lab_root,bootindex=0 -drive "file=$build/images/privilege-lab-data.raw,format=raw,if=none,id=lab_data" -device virtio-blk-pci,drive=lab_data,serial=omarchy-lab-data -drive "file=$seed,format=raw,media=cdrom,readonly=on" -nic none
}
boot_proof "$serial"
if [[ $suite == policy ]] && grep -q 'OMARCHY_PRIVILEGE_LAB policy reboot_required' "$serial"; then
    reboot_serial="$build/serial/policy-after-reboot.log"
    : >"$reboot_serial"
    boot_proof "$reboot_serial"
    cat "$reboot_serial" >>"$serial"
fi

setuid=false
isolation=false
verity=false
if [[ $suite == bootstrap ]]; then
    if grep -q 'OMARCHY_PRIVILEGE_LAB real_setuid_transition passed' "$serial"; then setuid=true; fi
    if grep -q 'OMARCHY_PRIVILEGE_LAB no_host_directory_or_usb passed' "$serial"; then isolation=true; fi
    if grep -q 'OMARCHY_PRIVILEGE_LAB guest_fs_verity_capable passed' "$serial"; then verity=true; fi
fi
passed=false
if [[ $setuid == true && $isolation == true && $verity == true ]]; then passed=true; fi
image_hash=$(sha256sum "$build/images/$(awk -F ' = ' '$1 == "filename" { print substr($2, 2, length($2)-2) }' "$lab/image.lock")" | awk '{print $1}')
test "$source_hash" = "$(sha256sum "$lab/guest-run.sh" | awk '{print $1}')" || {
    printf 'guest source changed during proof; report not accepted\n' >&2
    exit 70
}
if [[ $suite == policy ]]; then
    policy_verify_inputs "$repo" "$input_manifest" && test "$input_hash" = "$(sha256sum "$input_manifest" | awk '{print $1}')" \
        && policy_verify_seed "$seed_dir" "$seed_dir/policy-seed.sha256" \
        && test "$seed_iso_hash" = "$(sha256sum "$seed" | awk '{print $1}')" || {
        printf 'policy input or seed changed during proof; report not accepted\n' >&2
        exit 70
    }
    for marker in "policy_source_manifest_sha256=$input_hash" "policy_seed_manifest_sha256=$seed_manifest_hash"; do
        if [[ $(grep -c "OMARCHY_PRIVILEGE_LAB $marker" "$serial") -ne 2 ]]; then
            printf 'policy guest did not verify expected seed identity: %s\n' "$marker" >&2
            exit 70
        fi
    done
    if [[ $(grep -c 'OMARCHY_PRIVILEGE_LAB policy_seed_installed_verified' "$serial") -ne 2 ]]; then
        printf 'policy guest did not verify installed artifacts on both boots\n' >&2
        exit 70
    fi
    cp -- "$input_manifest" "$build/reports/policy-inputs.sha256"
    cp -- "$seed_dir/policy-seed.sha256" "$build/reports/policy-seed.sha256"
    chmod 0400 "$build/reports/policy-inputs.sha256" "$build/reports/policy-seed.sha256"
fi
qemu_hash=$(sha256sum "$(command -v qemu-system-x86_64)" | awk '{print $1}')
qemu_package_hash=$(sha256sum "$build/downloads/qemu-img-11.1.2-1-x86_64.pkg.tar.zst" | awk '{print $1}')
package_hash=$(sed -n 's/.*OMARCHY_PRIVILEGE_LAB package_sha256=\([0-9a-f]\{64\}\).*/\1/p' "$build/serial/prepare.log" | head -n 1)
package_signer=$(sed -n 's/.*OMARCHY_PRIVILEGE_LAB package_signer \([0-9A-F]\{40\}\).*/\1/p' "$build/serial/prepare.log" | head -n 1)
outcome=failed
if [[ $passed == true ]]; then outcome=passed; fi
if [[ $suite == bootstrap ]]; then
    printf '{"version":1,"passed":%s,"checks":{"real_setuid_transition":%s,"no_host_directory_or_usb":%s,"guest_fs_verity_capable":%s},"events":[{"phase":"bootstrap","request_id":"bootstrap-v1","outcome":"%s"}],"evidence":{"image_sha256":"%s","guest_source_sha256":"%s","qemu_sha256":"%s","qemu_package_sha256":"%s","polkit_package_sha256":"%s","polkit_package_source_url":"https://archive.archlinux.org/packages/p/polkit/polkit-127-3-x86_64.pkg.tar.zst","polkit_package_signature_status":"verified","polkit_package_signer":"%s"}}\n' "$passed" "$setuid" "$isolation" "$verity" "$outcome" "$image_hash" "$source_hash" "$qemu_hash" "$qemu_package_hash" "$package_hash" "$package_signer" >"$build/reports/bootstrap.json"
    if [[ $passed != true ]]; then
        printf 'bootstrap proof failed; inspect %s\n' "$serial" >&2
        exit 70
    fi
    exit 0
fi

if [[ $suite == crypto ]]; then
    crypto_checks=(
        only_up_and_uv_together_accepted
        invalid_shortened_utf8_before_pin
        enrolled_sk_application_verified
        modified_bound_invocation_refused
        broker_role_and_purpose_separated
        proof_provider_manifest_accepted
        production_manifest_rejects_proof_provider
        verifier_never_opens_authenticator
    )
    crypto_passed=true
    crypto_json=''
    for check in "${crypto_checks[@]}"; do
        value=false
        if grep -q "OMARCHY_PRIVILEGE_LAB $check passed" "$serial"; then value=true; fi
        if [[ $value != true ]]; then crypto_passed=false; fi
        if [[ -n $crypto_json ]]; then crypto_json+=','; fi
        crypto_json+="\"$check\":$value"
    done
    crypto_outcome=failed
    if [[ $crypto_passed == true ]]; then crypto_outcome=passed; fi
    printf '{"version":1,"passed":%s,"checks":{%s},"events":[{"phase":"crypto","request_id":"crypto-v1","outcome":"%s"}],"evidence":{"image_sha256":"%s","guest_source_sha256":"%s","qemu_sha256":"%s","qemu_package_sha256":"%s","polkit_package_sha256":"%s","polkit_package_source_url":"https://archive.archlinux.org/packages/p/polkit/polkit-127-3-x86_64.pkg.tar.zst","polkit_package_signature_status":"verified","polkit_package_signer":"%s"}}\n' "$crypto_passed" "$crypto_json" "$crypto_outcome" "$image_hash" "$source_hash" "$qemu_hash" "$qemu_package_hash" "$package_hash" "$package_signer" >"$build/reports/crypto.json"
    if [[ $crypto_passed != true ]]; then
        printf 'crypto proof failed; inspect %s\n' "$serial" >&2
        exit 70
    fi
    exit 0
fi

policy_checks=(
    all_eight_sources_covered
    absent_sources_are_empty_layers
    escaping_symlink_refused
    host_edit_cannot_change_pending_decision
    retained_or_dynamic_profile_refused
    ambiguous_exec_mapping_refused
    policy_denials_and_admins_survive
    unrelated_retained_local_actions_preserved
    corrupt_image_refuses
    verified_stock_authority_identity
    maintenance_waits_for_auth_not_command
    maintenance_uses_live_policy
    reenable_requires_new_snapshot
    reboot_requires_fresh_capture
    stock_authentication_pending_observed
)
policy_passed=true
policy_json=''
for check in "${policy_checks[@]}"; do
    value=false
    if grep -q "OMARCHY_PRIVILEGE_LAB $check passed" "$serial"; then value=true; fi
    if [[ $value != true ]]; then policy_passed=false; fi
    if [[ -n $policy_json ]]; then policy_json+=','; fi
    policy_json+="\"$check\":$value"
done
policy_outcome=failed
if [[ $policy_passed == true ]]; then policy_outcome=passed; fi
profile_image_digest=$(sed -n 's/.*profile_image_digest=\([0-9a-f]\{64\}\).*/\1/p' "$serial" | tail -n 1)
profile_verity_digest=$(sed -n 's/.*profile_verity_digest=\([0-9a-f]\{64\}\).*/\1/p' "$serial" | tail -n 1)
authority_pid=$(sed -n 's/.*authority_pid=\([1-9][0-9]*\).*/\1/p' "$serial" | tail -n 1)
authority_start_identity=$(sed -n 's/.*authority_start_identity=\([0-9a-f]\{64\}\).*/\1/p' "$serial" | tail -n 1)
authority_bus_owner=$(sed -n 's/.*authority_bus_owner=\(:[0-9]*\.[0-9]*\).*/\1/p' "$serial" | tail -n 1)
authority_mount_namespace=$(sed -n 's/.*authority_mount_namespace=\([0-9a-f]\{64\}\).*/\1/p' "$serial" | tail -n 1)
previous_boot_identity=$(sed -n 's/.*previous_boot=\([0-9a-f]\{64\}\) current_boot=.*/\1/p' "$serial" | tail -n 1)
current_boot_identity=$(sed -n 's/.*current_boot=\([0-9a-f]\{64\}\).*/\1/p' "$serial" | tail -n 1)
printf '{"version":1,"passed":%s,"checks":{%s},"events":[{"phase":"policy","request_id":"policy-v1","outcome":"%s"}],"evidence":{"image_sha256":"%s","guest_source_sha256":"%s","qemu_sha256":"%s","qemu_package_sha256":"%s","polkit_package_sha256":"%s","polkit_package_source_url":"https://archive.archlinux.org/packages/p/polkit/polkit-127-3-x86_64.pkg.tar.zst","polkit_package_signature_status":"verified","polkit_package_signer":"%s","policy_source_manifest_sha256":"%s","policy_seed_manifest_sha256":"%s","policy_seed_iso_sha256":"%s","profile_image_digest":"%s","profile_verity_digest":"%s","authority_pid":"%s","authority_start_identity":"%s","authority_bus_owner":"%s","authority_mount_namespace":"%s","previous_boot_identity":"%s","current_boot_identity":"%s"}}\n' "$policy_passed" "$policy_json" "$policy_outcome" "$image_hash" "$source_hash" "$qemu_hash" "$qemu_package_hash" "$package_hash" "$package_signer" "$input_hash" "$seed_manifest_hash" "$seed_iso_hash" "$profile_image_digest" "$profile_verity_digest" "$authority_pid" "$authority_start_identity" "$authority_bus_owner" "$authority_mount_namespace" "$previous_boot_identity" "$current_boot_identity" >"$build/reports/policy.json"
if [[ $policy_passed != true ]]; then
    printf 'policy proof failed; inspect %s\n' "$serial" >&2
    exit 70
fi
