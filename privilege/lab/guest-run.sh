#!/usr/bin/env bash
# Guest-only setup and proof actions. This script never runs on the host.
set -Eeuo pipefail

emit() {
    printf 'OMARCHY_PRIVILEGE_LAB %s\n' "$1"
}

authority_one_phase() {
    authority_one_current_phase=$1
    emit "authority_one_stage $1"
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

guest_data_device() {
    local data_device=/dev/disk/by-id/virtio-omarchy-lab-data
    require_lab_guest
    test "$(id -u)" = 0
    udevadm settle --timeout=30
    test -b "$data_device"
    udevadm info --query=property --name "$data_device" | grep -qx 'ID_SERIAL=omarchy-lab-data'
    printf '%s\n' "$data_device"
}

prepare() {
    package_dir=/var/lib/omarchy-privilege-lab-package
    package="$package_dir/polkit-128-1-x86_64.pkg.tar.zst"
    package_url="https://umea.archive.pkgbuild.com/packages/p/polkit/polkit-128-1-x86_64.pkg.tar.zst"
    install --directory --mode 0700 "$package_dir"
    # The signed cloud image can ship without an initialized pacman keyring. Populate it only
    # from the Arch keyring packaged inside that verified image before installing anything.
    test -f /usr/share/pacman/keyrings/archlinux.gpg
    pacman-key --init
    pacman-key --populate archlinux
    # Refresh first: the cloud image may carry an older signed database whose
    # package versions have disappeared from the current signed mirrors.
    pacman --sync --refresh --sysupgrade --ignore linux --noconfirm
    # The tiny disposable root cannot retain an upgrade cache and build inputs.
    pacman --sync --clean --clean --noconfirm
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
    test "$(pacman -Q polkit | awk '{print $2}')" = "128-1"
    pacman --sync --noconfirm gcc libfido2 make patch fsverity-utils python-pytest squashfs-tools strace
    command -v fsverity >/dev/null
    command -v mksquashfs >/dev/null
    systemctl mask systemd-networkd-wait-online.service systemd-time-wait-sync.service
    systemctl mask --now serial-getty@ttyS0.service
    emit "offline_waits masked"
    emit "serial_getty masked"
    if ! id ntw >/dev/null 2>&1; then
        useradd --create-home --uid 1000 --groups wheel ntw
    fi
    test "$(id -u ntw)" = "1000"
    data_device=$(guest_data_device)
    mkfs.ext4 -F -q -O verity "$data_device"
    rm -f /var/lib/omarchy-privilege-lab/resume-policy /var/lib/omarchy-privilege-lab/captured-before-reboot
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
ConditionPathExists=/var/lib/omarchy-privilege-lab-prepared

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
    trap 'emit "proof_seed error phase=${authority_one_current_phase:-none} function=${FUNCNAME[0]:-unknown} line=$LINENO"; sync; systemctl poweroff' ERR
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
    if test -f "$seed_mount/omarchy-privilege-lab-direct-queued"; then
        local direct_markers direct_case direct_driver=/run/omarchy-privilege-lab-direct-driver.sh
        direct_markers=$(find "$seed_mount" -maxdepth 1 -type f -name 'omarchy-privilege-lab-*' -printf '%f\n')
        test "$direct_markers" = omarchy-privilege-lab-direct-queued
        test ! -L "$seed_mount/omarchy-privilege-lab-direct-queued"
        (cd "$seed_mount" && sha256sum --check --status direct-queued-seed.sha256)
        direct_case=$(cat "$seed_mount/direct-queued-case")
        case $direct_case in
            true | output | frontend-precommit-loss | owner-precommit-loss | frontend-postcommit-loss) ;;
            *) return 64 ;;
        esac
        install --mode 0700 "$seed_mount/direct-queued-guest.sh" "$direct_driver"
        cmp -- "$seed_mount/direct-queued-guest.sh" "$direct_driver"
        emit "direct_queued_trusted_case=$direct_case"
        umount "$seed_mount"
        exec /usr/bin/bash "$direct_driver" "$direct_case"
    fi
    local activation_suite="" activation_case activation_count=0
    for activation_case in success root public authority send-failure launcher; do
        if test -f "$seed_mount/omarchy-privilege-lab-activation-handoff-$activation_case"; then
            activation_suite="activation-handoff-$activation_case"
            activation_count=$((activation_count + 1))
        fi
    done
    if [[ $activation_count -ne 0 ]]; then
        test "$activation_count" = 1
        (cd "$seed_mount" && sha256sum --check --status "$activation_suite-seed.sha256")
        local activation_driver=/run/omarchy-privilege-lab-handoff-driver.sh
        install --mode 0700 "$seed_mount/activation-handoff-guest.sh" "$activation_driver"
        cmp -- "$seed_mount/activation-handoff-guest.sh" "$activation_driver"
        emit "activation_handoff_trusted_case=$activation_suite"
        umount "$seed_mount"
        # Preserve the original service PID and journal stream used by guest_record_count.
        exec /usr/bin/bash "$activation_driver" "$activation_suite"
    fi
    if test -f "$seed_mount/omarchy-privilege-lab-bootstrap"; then
        suite=bootstrap
    elif test -f "$seed_mount/omarchy-privilege-lab-policy"; then
        suite=policy
    elif test -f "$seed_mount/omarchy-privilege-lab-crypto"; then
        suite=crypto
    elif test -f "$seed_mount/omarchy-privilege-lab-scope"; then
        suite=scope
    elif test -f "$seed_mount/omarchy-privilege-lab-scope-attacks"; then
        suite=scope-attacks
    elif test -f "$seed_mount/omarchy-privilege-lab-authority-one"; then
        suite=authority-one
    elif test -f "$seed_mount/omarchy-privilege-lab-interactive-scope"; then
        suite=interactive-scope
    elif test -f "$seed_mount/omarchy-privilege-lab-recovery-scope"; then
        suite=recovery-scope
    elif test -f "$seed_mount/omarchy-privilege-lab-authority-callbacks"; then
        suite=authority-callbacks
    elif test -f "$seed_mount/omarchy-privilege-lab-authority-admission"; then
        suite=authority-admission
    elif test -f "$seed_mount/omarchy-privilege-lab-authority-lifecycle"; then
        suite=authority-lifecycle
    elif test -f "$seed_mount/omarchy-privilege-lab-authority-timing"; then
        suite=authority-timing
    elif test -f "$seed_mount/omarchy-privilege-lab-authority-seat-loss"; then
        suite=authority-seat-loss
    elif test -f "$seed_mount/omarchy-privilege-lab-authority-multiple"; then
        suite=authority-multiple
    elif test -f "$seed_mount/omarchy-privilege-lab-authority-seat-death"; then
        suite=authority-seat-death
    elif test -f "$seed_mount/omarchy-privilege-lab-authority-reverse"; then
        suite=authority-reverse
    elif test -f "$seed_mount/omarchy-privilege-lab-authority"; then
        suite=authority
    else
        emit "proof_seed marker_absent device=$seed_device"
        umount "$seed_mount"
        trap - ERR
        return 0
    fi
    if [[ $suite == crypto ]]; then
        stage_crypto_from_seed "$seed_mount"
    elif [[ $suite == policy ]]; then
        stage_policy_from_seed "$seed_mount"
    elif [[ $suite == scope || $suite == scope-attacks || $suite == authority || $suite == authority-one || $suite == interactive-scope || $suite == recovery-scope || $suite == authority-callbacks || $suite == authority-admission || $suite == authority-lifecycle || $suite == authority-timing || $suite == authority-seat-loss || $suite == authority-multiple || $suite == authority-seat-death || $suite == authority-reverse ]]; then
        stage_native_from_seed "$suite" "$seed_mount"
    fi
    umount "$seed_mount"
    emit "proof_seed detected"
    if [[ $suite == authority-one ]]; then
        authority_one
    elif [[ $suite == authority-callbacks ]]; then
        authority_callbacks
    elif [[ $suite == authority-admission ]]; then
        authority_admission
    elif [[ $suite == authority-lifecycle ]]; then
        authority_lifecycle
    elif [[ $suite == authority-timing ]]; then
        authority_timing
    elif [[ $suite == authority-seat-loss ]]; then
        authority_seat_loss
    elif [[ $suite == authority-multiple ]]; then
        authority_multiple
    elif [[ $suite == authority-seat-death ]]; then
        authority_seat_death
    elif [[ $suite == authority-reverse ]]; then
        authority_reverse
    elif [[ $suite == interactive-scope ]]; then
        interactive_scope
    elif [[ $suite == recovery-scope ]]; then
        recovery_scope
    elif [[ $suite == scope-attacks ]]; then
        scope_attacks
    else
        "$suite"
    fi
    if [[ $suite == policy ]]; then
        policy_verify_installed
        emit "policy_seed_installed_verified"
    elif [[ $suite == crypto ]]; then
        crypto_verify_installed after
        crypto_verify_built_artifacts /opt/omarchy-privilege-crypto
        emit "crypto_seed_installed_reverified"
    elif [[ $suite == scope || $suite == scope-attacks || $suite == authority || $suite == authority-one || $suite == interactive-scope || $suite == recovery-scope || $suite == authority-callbacks || $suite == authority-admission || $suite == authority-lifecycle || $suite == authority-timing || $suite == authority-seat-loss || $suite == authority-multiple || $suite == authority-seat-death || $suite == authority-reverse ]]; then
        native_verify_installed "$suite"
        emit "${suite//-/_}_seed_installed_reverified"
    fi
    sync
    systemctl poweroff
    trap - ERR
}

native_seed_entry_count() {
    case $1 in
        scope) printf '%s\n' 5 ;;
        interactive-scope) printf '%s\n' 21 ;;
        recovery-scope) printf '%s\n' 2 ;;
        scope-attacks) printf '%s\n' 2 ;;
        authority | authority-one) printf '%s\n' 19 ;;
        authority-admission) printf '%s\n' 20 ;;
        authority-lifecycle | authority-timing | authority-seat-loss | authority-multiple | authority-seat-death | authority-reverse) printf '%s\n' 15 ;;
        authority-callbacks) printf '%s\n' 3 ;;
        *) return 1 ;;
    esac
}

stage_native_from_seed() {
    local suite=$1 seed_mount=$2 source_manifest_hash seed_manifest_hash expected_lines
    [[ $suite == scope || $suite == scope-attacks || $suite == authority || $suite == authority-one || $suite == interactive-scope || $suite == recovery-scope || $suite == authority-callbacks || $suite == authority-admission || $suite == authority-lifecycle || $suite == authority-timing || $suite == authority-seat-loss || $suite == authority-multiple || $suite == authority-seat-death || $suite == authority-reverse ]]
    expected_lines=$(native_seed_entry_count "$suite")
    test "$(wc -l <"$seed_mount/$suite-seed.sha256")" -eq "$expected_lines"
    (cd "$seed_mount" && sha256sum --check --status "$suite-seed.sha256")
    test "$(sha256sum "$0" | awk '{print $1}')" = "$(sha256sum "$seed_mount/guest-run.sh" | awk '{print $1}')"
    source_manifest_hash=$(sha256sum "$seed_mount/$suite-source.sha256" | awk '{print $1}')
    seed_manifest_hash=$(sha256sum "$seed_mount/$suite-seed.sha256" | awk '{print $1}')
    install --directory --mode 0700 /var/lib/omarchy-privilege-lab
    : >/var/lib/omarchy-privilege-lab/.nobackup
    if [[ $suite == recovery-scope ]]; then
        install --mode 0755 "$seed_mount/recovery-scope-suite" \
            /usr/local/libexec/privilege_recovery_scope_suite
    elif [[ $suite == authority-callbacks ]]; then
        install --mode 0755 "$seed_mount/authority-suite" /usr/local/libexec/privilege_authority_suite
        install --mode 0755 "$seed_mount/callback-suite" /usr/local/libexec/privilege_callback_suite
    elif [[ $suite == authority-admission ]]; then
        install --mode 0755 "$seed_mount/authority-suite" /usr/local/libexec/privilege_authority_suite
        install --mode 0755 "$seed_mount/requester-origin-proof-test" \
            /usr/local/libexec/privilege_requester_origin_proof_test
        install --mode 0755 "$seed_mount/policy-suite" /usr/local/libexec/privilege_policy_suite
        install --directory --mode 0755 /usr/lib/omarchy-privilege
        install --mode 0755 "$seed_mount/policy-transition" /usr/lib/omarchy-privilege/policy-transition
        install --directory --mode 0755 /usr/libexec/omarchy-privilege
        install --owner root --group root --mode 0755 "$seed_mount/scope-suite" \
            /usr/libexec/omarchy-privilege/privilege-scoped-relay
        install --owner root --group root --mode 0755 "$seed_mount/root-scoped-relay" \
            /usr/libexec/omarchy-privilege/privilege-scoped-relay-candidate
        runuser -u ntw -- /usr/libexec/omarchy-privilege/privilege-scoped-relay-candidate \
            </dev/null >/dev/null
        install --owner root --group root --mode 0755 "$seed_mount/production-broker-signer" \
            /usr/libexec/omarchy-privilege/privilege-broker-sign
        install --directory --mode 0700 /var/lib/omarchy-privilege-lab
        install --owner root --group root --mode 0600 "$seed_mount/admission-public-blob" \
            /var/lib/omarchy-privilege-lab/admission-public-blob
    elif [[ $suite == authority-lifecycle || $suite == authority-timing || $suite == authority-seat-loss || $suite == authority-multiple || $suite == authority-seat-death || $suite == authority-reverse ]]; then
        install --mode 0755 "$seed_mount/authority-suite" /usr/local/libexec/privilege_authority_suite
        install --mode 0755 "$seed_mount/policy-suite" /usr/local/libexec/privilege_policy_suite
        install --directory --mode 0755 /usr/lib/omarchy-privilege
        install --mode 0755 "$seed_mount/policy-transition" /usr/lib/omarchy-privilege/policy-transition
    elif [[ $suite == scope-attacks ]]; then
        install --mode 0755 "$seed_mount/scope-suite" /usr/local/libexec/privilege_scope_suite
        install --directory --owner root --group root --mode 0755 /usr/libexec/omarchy-privilege
        install --owner root --group root --mode 0755 "$seed_mount/scope-suite" \
            /usr/libexec/omarchy-privilege/privilege-scoped-relay
    else
        install --mode 0755 "$seed_mount/scope-suite" /usr/local/libexec/privilege_scope_suite
        install --directory --owner root --group root --mode 0755 /usr/libexec/omarchy-privilege
        install --owner root --group root --mode 0755 "$seed_mount/scope-suite" \
            /usr/libexec/omarchy-privilege/privilege-scoped-relay
        install --mode 0755 "$seed_mount/outcomes-test" /usr/local/libexec/privilege_outcomes_test
        install --mode 0755 "$seed_mount/requester-submissions-test" /usr/local/libexec/privilege_requester_submissions_test
        install --mode 0755 "$seed_mount/requester-status-proof-test" /usr/local/libexec/privilege_requester_status_proof_test
    fi
    if [[ $suite == authority || $suite == authority-one || $suite == interactive-scope ]]; then
        install --mode 0755 "$seed_mount/authority-suite" /usr/local/libexec/privilege_authority_suite
        install --mode 0755 "$seed_mount/policy-suite" /usr/local/libexec/privilege_policy_suite
        install --directory --mode 0755 /usr/lib/omarchy-privilege
        install --mode 0755 "$seed_mount/policy-transition" /usr/lib/omarchy-privilege/policy-transition
    fi
    if [[ $suite == interactive-scope ]]; then
        install --mode 0755 "$seed_mount/interactive-scope-suite" \
            /usr/local/libexec/privilege_interactive_scope_suite
        install --owner root --group root --mode 0755 "$seed_mount/production-broker-signer" \
            /usr/libexec/omarchy-privilege/privilege-broker-sign
    fi
    if [[ $suite == authority || $suite == authority-one || $suite == interactive-scope || $suite == authority-admission || $suite == authority-lifecycle || $suite == authority-timing || $suite == authority-seat-loss || $suite == authority-multiple || $suite == authority-seat-death || $suite == authority-reverse ]]; then
        local proof_root=/var/lib/omarchy-privilege-lab/crypto
        install --directory --mode 0755 /usr/libexec/omarchy-privilege
        install --owner root --group root --mode 0755 "$seed_mount/production-verifier" \
            /usr/libexec/omarchy-privilege/privilege-verify
        install --directory --mode 0700 "$proof_root"
        install --mode 0755 "$seed_mount/proof-signer" "$proof_root/privilege-sign"
        install --mode 0755 "$seed_mount/ssh-keygen" "$proof_root/ssh-keygen"
        install --mode 0755 "$seed_mount/ssh-sk-helper" "$proof_root/ssh-sk-helper"
        install --directory --mode 0700 "$proof_root/regress/misc/sk-dummy"
        install --mode 0755 "$seed_mount/sk-dummy.so" "$proof_root/regress/misc/sk-dummy/sk-dummy.so"
        install --mode 0600 "$seed_mount/production-manifest.json" "$proof_root/production-manifest.json"
        install --mode 0600 "$seed_mount/production-artifacts.sha256" "$proof_root/production-artifacts.sha256"
        install --mode 0600 "$seed_mount/proof-manifest.json" "$proof_root/proof-manifest.json"
        install --mode 0600 "$seed_mount/proof-artifacts.sha256" "$proof_root/proof-artifacts.sha256"
        install --mode 0755 "$seed_mount/authority-one-sign" /usr/local/libexec/omarchy-privilege-lab-sign
        install --mode 0700 "$seed_mount/authority-one-askpass" "$proof_root/askpass"
    fi
    install --mode 0600 "$seed_mount/$suite-seed.sha256" "/run/omarchy-privilege-lab-$suite-seed.sha256"
    native_verify_installed "$suite"
    emit "${suite//-/_}_seed_installed_verified"
    emit "${suite//-/_}_source_manifest_sha256=$source_manifest_hash"
    emit "${suite//-/_}_seed_manifest_sha256=$seed_manifest_hash"
}

native_verify_installed() {
    local suite=$1 name path expected actual
    local manifest="/run/omarchy-privilege-lab-$suite-seed.sha256"
    local names=(guest-run.sh scope-suite outcomes-test requester-submissions-test requester-status-proof-test)
    if [[ $suite == recovery-scope ]]; then
        names=(guest-run.sh recovery-scope-suite)
    elif [[ $suite == scope-attacks ]]; then
        names=(guest-run.sh scope-suite)
    elif [[ $suite == authority-callbacks ]]; then
        names=(guest-run.sh authority-suite callback-suite)
    elif [[ $suite == authority-admission ]]; then
        names=(guest-run.sh scope-suite root-scoped-relay authority-suite policy-suite policy-transition admission-public-blob
            production-verifier production-broker-signer
            production-manifest.json production-artifacts.sha256
            proof-signer proof-manifest.json proof-artifacts.sha256
            ssh-keygen ssh-sk-helper sk-dummy.so authority-one-sign authority-one-askpass)
    elif [[ $suite == authority-lifecycle || $suite == authority-timing || $suite == authority-seat-loss || $suite == authority-multiple || $suite == authority-seat-death || $suite == authority-reverse ]]; then
        names=(guest-run.sh authority-suite policy-suite policy-transition
            production-verifier production-manifest.json production-artifacts.sha256
            proof-signer proof-manifest.json proof-artifacts.sha256
            ssh-keygen ssh-sk-helper sk-dummy.so authority-one-sign authority-one-askpass)
    fi
    if [[ $suite == authority || $suite == authority-one || $suite == interactive-scope ]]; then
        names+=(authority-suite policy-suite policy-transition)
    fi
    if [[ $suite == interactive-scope ]]; then
        names+=(interactive-scope-suite production-broker-signer)
    fi
    if [[ $suite == authority || $suite == authority-one || $suite == interactive-scope ]]; then
        names+=(production-verifier production-manifest.json production-artifacts.sha256
            proof-signer proof-manifest.json proof-artifacts.sha256 ssh-keygen ssh-sk-helper
            sk-dummy.so authority-one-sign authority-one-askpass)
    fi
    for name in "${names[@]}"; do
        case $name in
            guest-run.sh) path=/usr/local/libexec/omarchy-privilege-lab-guest ;;
            scope-suite)
                if [[ $suite == authority-admission ]]; then
                    path=/usr/libexec/omarchy-privilege/privilege-scoped-relay
                else
                    path=/usr/local/libexec/privilege_scope_suite
                fi
                ;;
            root-scoped-relay) path=/usr/libexec/omarchy-privilege/privilege-scoped-relay-candidate ;;
            outcomes-test) path=/usr/local/libexec/privilege_outcomes_test ;;
            requester-submissions-test) path=/usr/local/libexec/privilege_requester_submissions_test ;;
            requester-status-proof-test) path=/usr/local/libexec/privilege_requester_status_proof_test ;;
            authority-suite) path=/usr/local/libexec/privilege_authority_suite ;;
            callback-suite) path=/usr/local/libexec/privilege_callback_suite ;;
            admission-public-blob) path=/var/lib/omarchy-privilege-lab/admission-public-blob ;;
            policy-suite) path=/usr/local/libexec/privilege_policy_suite ;;
            policy-transition) path=/usr/lib/omarchy-privilege/policy-transition ;;
            production-verifier) path=/usr/libexec/omarchy-privilege/privilege-verify ;;
            production-broker-signer) path=/usr/libexec/omarchy-privilege/privilege-broker-sign ;;
            production-manifest.json) path=/var/lib/omarchy-privilege-lab/crypto/production-manifest.json ;;
            production-artifacts.sha256) path=/var/lib/omarchy-privilege-lab/crypto/production-artifacts.sha256 ;;
            proof-signer) path=/var/lib/omarchy-privilege-lab/crypto/privilege-sign ;;
            proof-manifest.json) path=/var/lib/omarchy-privilege-lab/crypto/proof-manifest.json ;;
            proof-artifacts.sha256) path=/var/lib/omarchy-privilege-lab/crypto/proof-artifacts.sha256 ;;
            ssh-keygen) path=/var/lib/omarchy-privilege-lab/crypto/ssh-keygen ;;
            ssh-sk-helper) path=/var/lib/omarchy-privilege-lab/crypto/ssh-sk-helper ;;
            sk-dummy.so) path=/var/lib/omarchy-privilege-lab/crypto/regress/misc/sk-dummy/sk-dummy.so ;;
            authority-one-sign) path=/usr/local/libexec/omarchy-privilege-lab-sign ;;
            authority-one-askpass) path=/var/lib/omarchy-privilege-lab/crypto/askpass ;;
            interactive-scope-suite) path=/usr/local/libexec/privilege_interactive_scope_suite ;;
            recovery-scope-suite) path=/usr/local/libexec/privilege_recovery_scope_suite ;;
        esac
        test "$(awk -v name="$name" '$2 == name { count++ } END { print count+0 }' "$manifest")" -eq 1
        expected=$(awk -v name="$name" '$2 == name { print $1 }' "$manifest")
        [[ $expected =~ ^[0-9a-f]{64}$ ]]
        actual=$(sha256sum "$path" | awk '{print $1}')
        test "$actual" = "$expected"
    done
}

scope() {
    require_lab_guest
    test -f /var/lib/omarchy-privilege-lab-prepared
    test "$(id -u ntw)" = 1000
    install --directory --mode 0700 /run/omarchy-privilege-lab
    : >/run/omarchy-privilege-lab/.nobackup
    run_marked_native_suite requester-status-proof /run/omarchy-privilege-lab/requester-status-proof.log \
        /usr/local/libexec/privilege_requester_status_proof_test --guest
    run_marked_native_suite scope /run/omarchy-privilege-lab/scope.log \
        /usr/local/libexec/privilege_scope_suite run
    run_marked_native_suite outcomes /run/omarchy-privilege-lab/outcomes.log \
        /usr/local/libexec/privilege_outcomes_test --guest
    run_marked_native_suite requester-submissions /run/omarchy-privilege-lab/requester-submissions.log \
        /usr/local/libexec/privilege_requester_submissions_test --guest
    emit "scope passed"
}

scope_attacks() {
    require_lab_guest
    test -f /var/lib/omarchy-privilege-lab-prepared
    test "$(id -u ntw)" = 1000
    install --directory --mode 0700 /run/omarchy-privilege-lab
    : >/run/omarchy-privilege-lab/.nobackup
    run_marked_native_suite scope-attacks /run/omarchy-privilege-lab/scope-attacks.log \
        /usr/local/libexec/privilege_scope_suite run
    emit "scope-attacks passed"
}

interactive_scope() {
    require_lab_guest
    test -f /var/lib/omarchy-privilege-lab-prepared
    test "$(id -u ntw)" = 1000
    install --directory --mode 0700 /run/omarchy-privilege-lab
    : >/run/omarchy-privilege-lab/.nobackup
    # This uses the existing disposable-guest activation path. It creates a real, active stock
    # polkit instance and profile snapshot; the staged signing material is guest-only proof
    # material, never a production broker signer.
    authority true
    # The queued POR fixture uses the staged software broker signer with this disposable,
    # root-owned Ed25519 key.  It is generated only inside the offline guest.
    authority_broker_key
    run_marked_native_suite interactive-scope /run/omarchy-privilege-lab/interactive-scope.log \
        /usr/local/libexec/privilege_interactive_scope_suite run
    emit "interactive-scope passed"
}

recovery_scope() {
    require_lab_guest
    test -f /var/lib/omarchy-privilege-lab-prepared
    install --directory --mode 0700 /run/omarchy-privilege-lab
    : >/run/omarchy-privilege-lab/.nobackup
    run_marked_native_suite recovery-scope /run/omarchy-privilege-lab/recovery-scope.log \
        /usr/local/libexec/privilege_recovery_scope_suite run
    emit "recovery-scope passed"
}

authority_callbacks() {
    local observations=/var/lib/omarchy-privilege-lab-authority/observations observation
    require_lab_guest
    test -f /var/lib/omarchy-privilege-lab-prepared
    test "$(id -u ntw)" = 1000
    test ! -L /var/lib/omarchy-privilege-lab-authority
    test ! -L "$observations"
    install --directory --mode 0700 /var/lib/omarchy-privilege-lab-authority "$observations"
    : >/var/lib/omarchy-privilege-lab-authority/.nobackup
    for observation in aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb; do
        test ! -L "$observations/$observation"
        rm -f -- "$observations/$observation"
    done
    install --directory --mode 0700 /run/omarchy-privilege-lab
    : >/run/omarchy-privilege-lab/.nobackup
    rm -f -- /usr/share/polkit-1/actions/org.omarchy.privilege-lab.authority.policy
    install --mode 0644 /dev/stdin /etc/polkit-1/rules.d/47-omarchy-privilege-lab-authority.rules <<'EOF'
polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.policykit.exec" &&
        action.lookup("program") == "/usr/local/libexec/privilege_authority_suite" &&
        subject.user == "ntw") {
        return polkit.Result.AUTH_ADMIN;
    }
});
polkit.addAdminRule(function(action, subject) {
    if (action.id == "org.freedesktop.policykit.exec" &&
        action.lookup("program") == "/usr/local/libexec/privilege_authority_suite" &&
        subject.user == "ntw") { return ["unix-user:root"]; }
});
EOF
    systemctl restart polkit.service
    run_marked_native_suite authority-callbacks /run/omarchy-privilege-lab/callback.log \
        /usr/local/libexec/privilege_callback_suite run
    emit "authority-callbacks passed"
}

run_marked_native_suite() {
    local suite=$1 log=$2 marker_file native_status
    shift 2
    marker_file=$(mktemp "/run/omarchy-privilege-lab/$suite-markers.XXXXXXXX")
    test "$(stat -c '%u:%a' "$marker_file")" = 0:600
    exec 3<>"$marker_file"
    rm -f -- "$marker_file"
    if "$@" >"$log" 2>&1; then
        native_status=0
    else
        native_status=$?
    fi
    if ((native_status != 0)); then
        exec 3>&-
        printf '%s native exit=%s\n' "$suite" "$native_status" >&2
        sed -n '1,32p' "$log" >&2
        tail -n 32 "$log" >&2
        return 1
    fi
    if ! lab_relay_native_assertions "$suite" /proc/self/fd/3; then
        exec 3>&-
        printf '%s native FD3 marker channel was incomplete or malformed\n' "$suite" >&2
        return 1
    fi
    exec 3>&-
    sed -n '1,64p' "$log"
}

clear_authority_one_key_outputs() {
    local proof_root=$1 output
    test -d "$proof_root" && test ! -L "$proof_root"
    for output in approval-key approval-key.pub public-key.blob key-inputs.sha256; do
        test ! -L "$proof_root/$output"
    done
    for output in approval-key approval-key.pub public-key.blob key-inputs.sha256; do
        rm -f -- "$proof_root/$output"
    done
}

authority_fake_key() {
    local event_prefix=${1//-/_}
    local proof_root=/var/lib/omarchy-privilege-lab/crypto
    local key_type key_base64
    python3 - "$proof_root/production-manifest.json" "$proof_root/proof-manifest.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    production = json.load(source)
with open(sys.argv[2], encoding="utf-8") as source:
    proof = json.load(source)
assert production["mode"] == "production" and production["proof_provider"] is False
assert proof["mode"] == "proof" and proof["proof_provider"] is True
assert production["source_tree_sha256"] == proof["source_tree_sha256"]
PY
    /usr/libexec/omarchy-privilege/privilege-verify --capabilities | \
        grep -Fx '{"version":1,"proof_provider":false,"offline_verify":true}'
    clear_authority_one_key_outputs "$proof_root"
    DISPLAY=:proof SSH_ASKPASS="$proof_root/askpass" SSH_ASKPASS_REQUIRE=force \
        SSH_SK_HELPER="$proof_root/ssh-sk-helper" \
        SSH_SK_PROVIDER="$proof_root/regress/misc/sk-dummy/sk-dummy.so" \
        "$proof_root/ssh-keygen" -q -t ed25519-sk \
        -w "$proof_root/regress/misc/sk-dummy/sk-dummy.so" \
        -O verify-required -O application=ssh:ntw -N '' -f "$proof_root/approval-key"
    read -r key_type key_base64 _ <"$proof_root/approval-key.pub"
    test "$key_type" = sk-ssh-ed25519@openssh.com
    test -n "$key_base64"
    printf '%s' "$key_base64" | base64 --decode >"$proof_root/public-key.blob"
    chmod 0600 "$proof_root/approval-key" "$proof_root/approval-key.pub" "$proof_root/public-key.blob"
    test "$(stat -c '%u:%a' "$proof_root/public-key.blob")" = 0:600
    (cd "$proof_root" && sha256sum approval-key approval-key.pub public-key.blob >key-inputs.sha256)
    chmod 0600 "$proof_root/key-inputs.sha256"
    (cd "$proof_root" && sha256sum --check --status key-inputs.sha256)
    emit "${event_prefix}_public_key_sha256=$(sha256sum "$proof_root/public-key.blob" | awk '{print $1}')"
    emit "${event_prefix}_key_attested"
}

authority_broker_key() {
    local proof_root=/var/lib/omarchy-privilege-lab/crypto
    local key_type key_base64
    install --directory --owner root --group root --mode 0700 "$proof_root"
    rm -f -- "$proof_root/broker-key" "$proof_root/broker-key.pub" "$proof_root/broker-key.blob"
    /usr/bin/ssh-keygen -q -t ed25519 -N '' -f "$proof_root/broker-key"
    read -r key_type key_base64 _ <"$proof_root/broker-key.pub"
    test "$key_type" = ssh-ed25519
    test -n "$key_base64"
    printf '%s' "$key_base64" | base64 --decode >"$proof_root/broker-key.blob"
    chmod 0600 "$proof_root/broker-key" "$proof_root/broker-key.pub" "$proof_root/broker-key.blob"
    test "$(stat -c '%u:%a' "$proof_root/broker-key")" = 0:600
    test "$(stat -c '%u:%a' "$proof_root/broker-key.pub")" = 0:600
    test "$(stat -c '%u:%a' "$proof_root/broker-key.blob")" = 0:600
    test "$(wc -c <"$proof_root/broker-key.blob")" -eq 51
}

authority_one() {
    authority true
}

authority_admission() {
    authority true admission
}

authority_lifecycle() {
    authority_fake_key authority-lifecycle
    run_lifecycle_phases
    (cd /var/lib/omarchy-privilege-lab/crypto && sha256sum --check --status key-inputs.sha256)
    emit "authority-lifecycle passed"
}

authority_timing() {
    authority_fake_key authority-timing
    authority true timing
    (cd /var/lib/omarchy-privilege-lab/crypto && sha256sum --check --status key-inputs.sha256)
    emit "authority-timing passed"
}

authority_seat_loss() {
    authority_fake_key authority-seat-loss
    authority true seat-loss
    (cd /var/lib/omarchy-privilege-lab/crypto && sha256sum --check --status key-inputs.sha256)
    emit "authority-seat-loss passed"
}

authority_multiple() {
    authority_fake_key authority-multiple
    authority true multiple
    (cd /var/lib/omarchy-privilege-lab/crypto && sha256sum --check --status key-inputs.sha256)
    emit "authority-multiple passed"
}

authority_seat_death() {
    authority_fake_key authority-seat-death
    authority true seat-death
    (cd /var/lib/omarchy-privilege-lab/crypto && sha256sum --check --status key-inputs.sha256)
    emit "authority-seat-death passed"
}

authority_reverse() {
    # Two private target queue mount namespaces run inside this one offline guest.
    authority_fake_key authority-reverse
    authority true reverse
    (cd /var/lib/omarchy-privilege-lab/crypto && sha256sum --check --status key-inputs.sha256)
    emit "authority-reverse passed"
}

run_lifecycle_phases() {
    authority true lifecycle-death || return 1
    systemctl reset-failed polkit.service || return 1
    authority true lifecycle-deny || return 1
    systemctl reset-failed polkit.service || return 1
    authority true lifecycle-implicit
}

authority_policy_result() {
    case $1 in
        false|admission|lifecycle-death|timing|seat-loss|multiple|seat-death|reverse) printf '%s\n' AUTH_ADMIN ;;
        lifecycle-deny) printf '%s\n' NO ;;
        lifecycle-implicit) printf '%s\n' YES ;;
        *) return 1 ;;
    esac
}

lifecycle_polkit_start_diagnostics() {
    systemctl show polkit.service --no-pager \
        --property=LoadState,ActiveState,SubState,Result,ExecMainStatus,NRestarts \
        | sed -n '1,8p' >&2 || true
    journalctl --unit polkit.service --no-pager --output=cat --lines 12 \
        | sed -n '1,12p' >&2 || true
}

lifecycle_queue_turn_ready() {
    local path=$1 phase=$2 expected_uid=$3
    [[ $expected_uid =~ ^[0-9]+$ ]] || return 1
    case $phase in
        false|admission|lifecycle-death|timing|seat-loss|multiple|seat-death|reverse)
            test ! -e "$path" && test ! -L "$path"
            ;;
        lifecycle-deny|lifecycle-implicit)
            python3 - "$path" "$expected_uid" <<'PY'
import fcntl
import os
import stat
import sys

try:
    descriptor = os.open(sys.argv[1], os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    identity = os.fstat(descriptor)
    if not stat.S_ISREG(identity.st_mode) or identity.st_uid != int(sys.argv[2]) or stat.S_IMODE(identity.st_mode) != 0o600:
        raise ValueError("queue turn inode is not the expected target file")
    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
except (OSError, ValueError):
    raise SystemExit(1)
PY
            ;;
        *) return 1 ;;
    esac
}

authority_runtime_parent_ready() {
    local parent=$1
    test -d "$parent" && test ! -L "$parent" &&
        test "$(stat -c '%u:%g:%a' "$parent")" = 0:0:755
}

authority_runtime_parent_adversarial_test() {
    local scratch
    scratch=$(mktemp -d /run/omarchy-privilege-runtime-parent.XXXXXXXX)
    chmod 0755 "$scratch"
    chown ntw:ntw "$scratch"
    if authority_runtime_parent_ready "$scratch"; then return 1; fi
    chown root:root "$scratch"
    authority_runtime_parent_ready "$scratch"
    rmdir -- "$scratch"
    ln -s /run/user "$scratch"
    if authority_runtime_parent_ready "$scratch"; then return 1; fi
    rm -- "$scratch"
}

lab_relay_native_assertions() {
    local suite=$1 source=$2 check count
    local -a checks
    case $suite in
        scope|scope-attacks)
            checks=(
                restart_record_refuses_until_closure child_and_grandchild_remain_remote
                closed_descriptors_remain_remote copied_descriptor_does_not_enroll_sibling
                uid_and_environment_forgery_refused unauthorized_cgroup_migration_refused
                missing_or_wrong_mode_refuses reparented_descendant_remains_remote
                explicit_closure_restores_local broker_unavailable_never_falls_back
                ptrace_attempt_refused memory_write_attempt_refused
                stale_pidfd_cannot_impersonate_scope
            )
            ;;
        outcomes)
            checks=(
                committed_result_never_becomes_not_started crash_before_commit_is_unknown
                crash_after_commit_remains_committed exec_before_response_remains_committed
                cancel_commit_race_linearized missing_or_corrupt_outcome_is_unknown
            )
            ;;
        requester-submissions) checks=(requester_submission_ledger) ;;
        requester-status-proof) checks=(requester_status_proof) ;;
        interactive-scope)
            checks=(interactive_master_pty_refused interactive_held_wrong_operation_refused interactive_held_mismatched_ack_refused interactive_held_expiry_refused interactive_replayed_ack_refused interactive_released_disconnect_closes_scope interactive_s2_tree_reparent_refuses_after_closure interactive_silent_slots_expire_before_critical_response interactive_kernel_peer interactive_factory interactive_fair_pils_pila_pilr_exit42 queued_por_original_owner_submission queued_por_cancelled_owner_refused queued_por_scope_closed_owner_refused queued_por_cgroup_drifted_owner_refused queued_por_borrowed_scope_expired_owner_refused)
            ;;
        recovery-scope) checks=(recovery_helper_cgroup_contained) ;;
        authority-callbacks)
            checks=(
                non_root_response_sender_rejected uid_zero_response_subject_rejected
                disallowed_identity_rejected cross_job_cookie_rejected
            )
            ;;
        authority-admission)
            checks=(
                relative_path_refused unsupported_form_refused writable_executable_refused
                writable_ancestor_refused invalid_permissions_refused executable_replacement_refused
                broker_wrong_route_binding_refused broker_wrong_uid_refused
                broker_wrong_cgroup_refused
                broker_legacy_prepare_refused broker_accepts_exact_scoped_kernel_peer
                broker_duplicate_request_refused
                broker_invalid_authority_refused broker_second_pending_job_accepted
                broker_pending_cap_refused broker_fixture_cancels_prepared_request
                broker_fixture_cancels_second_request broker_terminal_pending_request_retires
                broker_target_close_cancels_prepared_request
                v2_unbound_controller_refused
                v2_pap1_receipt_refused_at_commit
                v2_claimed_origin_sidecar_bound_and_pap2_receipt_commits_attested_owner
            broker_route_rpc_open_launch_and_close
            broker_route_rpc_changed_enrolled_public_key_refused_at_admission
            broker_route_rpc_policy_drift_refuses_launch
            broker_route_rpc_policy_drift_refuses_classify
            broker_route_rpc_maintenance_closes_scope
            broker_route_rpc_socket_tamper_refused broker_route_rpc_unauthorized_group_refused
            broker_route_rpc_status_unknown_and_prepare_unavailable
            broker_service_legacy_prepare_refused
            broker_onward_precommit_binds_before_challenge
            broker_scoped_relay_rpc_launches_after_ack
            broker_scoped_relay_rpc_returns_exactly_one_pidfd_and_streams
            broker_scoped_relay_rpc_socket_tamper_refused
            broker_scoped_relay_rpc_close_reaps_unclaimed_relay
            broker_scoped_relay_rpc_expiry_reaps_unclaimed_relay
            broker_scoped_relay_rpc_root_artifact_launches
            broker_target_admission_probe_live_scoped_precommit
            v4_signed_seat_proof_commits_and_finishes_zero
            v4_removed_key_refuses_at_authority_before_verify
            v4_lowered_flag_settles_pending_job_not_started
            controller_invalid_capability_reaps_relay_before_return
            requester_origin_proof_scoped_once
            broker_requester_proof_rpc_success_and_replay_refused
            broker_requester_status_proof_rpc_recovers_after_original_caller_exits
            broker_requester_status_proof_rpc_modified_target_signature_refused
            broker_requester_status_proof_rpc_scoped_requester_refused
            broker_requester_proof_rpc_invalid_policy_refused_before_submission
            )
            ;;
        lifecycle-death) checks=(agent_death_has_no_fallback) ;;
        lifecycle-deny) checks=(native_denial_preserved) ;;
        lifecycle-implicit) checks=(implicit_authorization_requires_approval) ;;
        authority-timing)
            checks=(cancel_before_commit_is_not_started expiry_before_commit_refuses)
            ;;
        authority-seat-loss)
            checks=(seat_lock_before_commit_refuses disconnect_before_commit_refuses)
            ;;
        authority-multiple)
            checks=(
                two_jobs_one_scope_fresh_ids old_receipt_refused_for_new_job
                second_fresh_approval_required
            )
            ;;
        authority-seat-death)
            checks=(
                seat_death_before_commit_closes_resources
                seat_death_after_commit_closes_resources
                post_commit_cancel_never_promises_nonexecution
            )
            ;;
        authority-reverse)
            checks=(simultaneous_reverse_routes_no_deadlock)
            ;;
        authority-one)
            checks=(
                root_sender_subject_uid_accepted real_uid_and_environment command_cwd_is_root
                fd9_released_at_command_start target_turn_blocks_then_releases_during_command
                committed_job_polls_pending_while_held_command_runs
                independent_job_progresses_during_committed_execution
                committed_result_never_becomes_not_started
                unrelated_turn_sender_rejected
                mutated_or_reused_approval_refused_before_commit
            )
            ;;
        authority)
            checks=(
                root_sender_subject_uid_accepted real_uid_and_environment command_cwd_is_root
                fd9_released_at_command_start target_turn_blocks_then_releases_during_command
                committed_job_polls_pending_while_held_command_runs
                independent_job_progresses_during_committed_execution
                committed_result_never_becomes_not_started
                unrelated_turn_sender_rejected
                mutated_or_reused_approval_refused_before_commit
                two_jobs_one_scope_fresh_ids old_receipt_refused_for_new_job
                second_fresh_approval_required disallowed_identity_rejected
                relative_path_refused unsupported_form_refused writable_executable_refused
                writable_ancestor_refused invalid_permissions_refused
                executable_replacement_refused non_root_response_sender_rejected
                uid_zero_response_subject_rejected cross_job_cookie_rejected
                agent_death_has_no_fallback native_denial_preserved
                implicit_authorization_requires_approval ptrace_attempt_refused
                memory_write_attempt_refused pid_reuse_refused
                cancel_before_commit_is_not_started seat_lock_before_commit_refuses
                disconnect_before_commit_refuses expiry_before_commit_refuses
                simultaneous_reverse_routes_no_deadlock
                seat_death_before_commit_closes_resources
                seat_death_after_commit_closes_resources
                post_commit_cancel_never_promises_nonexecution
                v2_unbound_controller_refused
            )
            ;;
        *) return 1 ;;
    esac
    test -f "$source" || return 1
    test "$(wc -l <"$source")" -eq "${#checks[@]}" || return 1
    for check in "${checks[@]}"; do
        count=$(grep -Fxc "OMARCHY_PRIVILEGE_LAB $check passed" "$source") || return 1
        test "$count" -eq 1 || return 1
    done
    # Consume console reset bytes or a login prompt before the first proof record.
    printf '\n'
    emit "native_console_sync"
    emit "native_assertion_relay_begin"
    if [[ $suite == scope-attacks ]]; then
        for check in ptrace_attempt_refused memory_write_attempt_refused stale_pidfd_cannot_impersonate_scope; do
            emit "native_assertion $check passed"
        done
    elif [[ $suite == scope ]]; then
        for check in "${checks[@]:0:10}"; do
            emit "native_assertion $check passed"
        done
    else
        for check in "${checks[@]}"; do
            emit "native_assertion $check passed"
        done
    fi
}

authority() {
    local one_request=${1:-false}
    local admission=${2:-false}
    local lifecycle_phase=${2:-false} policy_result
    local data_device data_mount=/mnt/omarchy-privilege-lab-data
    local snapshot_root=/mnt/omarchy-privilege-lab-data/authority-root
    local image=/var/lib/omarchy-privilege/policy/profile.squashfs
    local enrollment=/var/lib/omarchy-privilege/policy/policy.enrollment
    local review=/var/lib/omarchy-privilege/policy/policy.review
    local manifest=/var/lib/omarchy-privilege/policy/profile-manifest.json
    local administrator_enrollment=/etc/omarchy-privilege/administrator-enrollment-v1
    local directory target relative symlink target_path source_digest review_digest listener_pid native_status marker_file marker_suite requester_origin_marker requester_origin_reader requester_origin_contents requester_origin_status absent_directory
    local public_blob=/var/lib/omarchy-privilege-lab/crypto/public-key.blob
    require_lab_guest
    test "$(id -u ntw)" = 1000
    authority_runtime_parent_adversarial_test
    # Remote broker policy requires a positive generation. The root enrollment phase creates
    # this file before capturing the first profile; the disposable guest does the same.
    install --directory --owner root --group root --mode 0700 /var/lib/omarchy-privilege
    install --directory --owner root --group root --mode 0700 /var/lib/omarchy-privilege/policy
    if [[ ! -e /var/lib/omarchy-privilege/profile-epoch ]]; then
        printf '1\n' >/var/lib/omarchy-privilege/profile-epoch
        chmod 0600 /var/lib/omarchy-privilege/profile-epoch
    fi
    test "$(stat -c '%u:%a' /var/lib/omarchy-privilege/profile-epoch)" = 0:600
    local profile_epoch
    profile_epoch=$(cat /var/lib/omarchy-privilege/profile-epoch)
    [[ $profile_epoch =~ ^[1-9][0-9]*$ ]]
    policy_result=$(authority_policy_result "$lifecycle_phase") || return 1
    if [[ $one_request == true ]]; then
        install --directory --mode 0700 /var/lib/omarchy-privilege /var/lib/omarchy-privilege/scopes
        install --directory --mode 0700 /etc/omarchy-privilege
        install --directory --mode 0700 /run/omarchy-privilege
        install --directory --mode 0750 /run/omarchy-privilege-broker
        install --directory --mode 0700 /run/omarchy-privilege-lab
        chown root:wheel /run/omarchy-privilege-broker
        install --directory --mode 0700 /sys/fs/cgroup/omarchy-privilege
        printf 'installed\n' >/etc/omarchy-privilege/installed
        chmod 0600 /etc/omarchy-privilege/installed
        if ! /usr/local/libexec/privilege_policy_suite maintenance \
            >/run/omarchy-privilege-lab/quiet-maintenance.log 2>&1; then
            sed -n '1,24p' /run/omarchy-privilege-lab/quiet-maintenance.log >&2
            if [[ $lifecycle_phase == lifecycle-* ]]; then lifecycle_polkit_start_diagnostics; fi
            return 1
        fi
        test ! -e /run/omarchy-privilege/authority-instance-v1
        ! mountpoint -q /run/omarchy-policy-image
        printf 'enabled\n' >/var/lib/omarchy-privilege/mode
        chmod 0600 /var/lib/omarchy-privilege/mode
        if [[ $admission == admission ]]; then
            loginctl enable-linger ntw
            systemctl start user@1000.service
            systemctl is-active --quiet user@1000.service
        fi
        test ! -L /run/user
        install --directory --mode 0755 /run/user
        authority_runtime_parent_ready /run/user
        install --directory --owner ntw --group ntw --mode 0700 /run/user/1000
        install --directory --owner ntw --group ntw --mode 0700 /run/user/1000/omarchy-auth-prompts
        test "$(stat -c '%u:%g:%a' /run/user/1000)" = 1000:1000:700
        test "$(stat -c '%u:%g:%a' /run/user/1000/omarchy-auth-prompts)" = 1000:1000:700
        lifecycle_queue_turn_ready /run/user/1000/omarchy-auth-prompts/pkexec.lock "$lifecycle_phase" 1000
        if [[ $admission == admission ]]; then
            public_blob=/var/lib/omarchy-privilege-lab/admission-public-blob
            test -s "$public_blob" && test ! -L "$public_blob"
            test "$(stat -c '%u:%a' "$public_blob")" = 0:600
            authority_broker_key
            emit "authority_admission_public_blob_sha256=$(sha256sum "$public_blob" | awk '{print $1}')"
            authority_fake_key authority-admission
            public_blob=/var/lib/omarchy-privilege-lab/crypto/public-key.blob
        elif [[ $lifecycle_phase == false ]]; then
            authority_fake_key authority-one
        fi
    else
        scope
        authority_fake_key authority
        test ! -L /run/user
        install --directory --mode 0755 /run/user
        authority_runtime_parent_ready /run/user
        install --directory --owner ntw --group ntw --mode 0700 /run/user/1000
        install --directory --owner ntw --group ntw --mode 0700 /run/user/1000/omarchy-auth-prompts
        lifecycle_queue_turn_ready /run/user/1000/omarchy-auth-prompts/pkexec.lock false 1000
    fi
    printf 'enabled\n' >/var/lib/omarchy-privilege/mode
    chmod 0600 /var/lib/omarchy-privilege/mode
    install --directory --mode 0700 /run/omarchy-privilege-lab
    : >/run/omarchy-privilege-lab/.nobackup
    install --directory --mode 0755 /etc/polkit-1/actions /run/polkit-1/actions \
        /run/polkit-1/rules.d /usr/local/share/polkit-1/actions
    absent_directory=/usr/local/share/polkit-1/rules.d
    if test -e "$absent_directory"; then rmdir "$absent_directory"; fi
    test ! -e "$absent_directory"
    rm -f -- /usr/share/polkit-1/actions/org.omarchy.privilege-lab.authority.policy
    install --mode 0644 /dev/stdin /etc/polkit-1/rules.d/47-omarchy-privilege-lab-authority.rules <<EOF
polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.policykit.exec" &&
        action.lookup("program") == "/usr/local/libexec/privilege_authority_suite" &&
        subject.user == "ntw") {
        return polkit.Result.$policy_result;
    }
});
polkit.addAdminRule(function(action, subject) {
    if (action.id == "org.freedesktop.policykit.exec" &&
        action.lookup("program") == "/usr/local/libexec/privilege_authority_suite" &&
        subject.user == "ntw") { return ["unix-user:root"]; }
});
EOF
    install --directory --mode 0700 "$data_mount"
    data_device=$(guest_data_device)
    if ! mountpoint -q "$data_mount"; then mount "$data_device" "$data_mount"; fi
    if [[ $one_request == true ]]; then authority_one_phase data_mounted; fi
    rm -rf -- "$snapshot_root"
    rm -f -- "$image"
    if [[ $one_request == true ]]; then authority_one_phase old_snapshot_removed; fi
    install --directory --mode 0700 "$snapshot_root"
    : >"$snapshot_root/.nobackup"
    while IFS= read -r directory; do
        relative=${directory#/}
        target="$snapshot_root/$relative"
        install --directory --mode 0755 "$target"
        if test ! -e "$directory"; then continue; fi
        test "$(readlink -f "$directory")" = "$directory"
        while IFS= read -r symlink; do
            target_path=$(readlink -f "$symlink")
            case $target_path in
                "$directory"/*) ;;
                *) return 1 ;;
            esac
        done < <(find "$directory" -type l -print)
        cp -a "$directory/." "$target/"
    done < <(policy_source_directories)
    chmod -R a+rX "$snapshot_root/etc/polkit-1" "$snapshot_root/run/polkit-1" \
        "$snapshot_root/usr/local/share/polkit-1" "$snapshot_root/usr/share/polkit-1"
    if [[ $one_request == true ]]; then authority_one_phase source_copied; fi
    mksquashfs "$snapshot_root" "$image" -noappend -all-root -quiet
    if [[ $one_request == true ]]; then authority_one_phase snapshot_built; fi
    fsverity enable --block-size=1024 "$image"
    if [[ $lifecycle_phase == lifecycle-* ]]; then
        emit "authority_lifecycle_${lifecycle_phase#lifecycle-}_profile_sha256=$(sha256sum "$image" | awk '{print $1}')"
    fi
    if [[ $one_request == true ]]; then authority_one_phase verity_enabled; fi
    install --directory --mode 0700 /etc/omarchy-privilege
    : >"$review"
    chmod 0600 "$review"
    : >"$enrollment"
    chmod 0600 "$enrollment"
    local measure_output measure_status
    if measure_output=$(/usr/local/libexec/privilege_policy_suite measure "$image" "$enrollment" "$review" 2>&1); then
        measure_status=0
    else
        measure_status=$?
    fi
    if ((measure_status != 0)); then
        printf 'authority_one_measure exit=%s\n' "$measure_status" >&2
        printf '%s\n' "$measure_output" | sed -n '1,8p' >&2
        return 1
    fi
    source_digest=$(printf '%s\n' "$measure_output" | sed -n 's/^source_tree_sha256=\([0-9a-f]\{64\}\)$/\1/p')
    printf '{"version":1,"inventory_sha256":"0000000000000000000000000000000000000000000000000000000000000000","source_tree_sha256":"%s","complete_dependency_review":true,"no_retained_authorization":true,"reviewed_mappings":[{"executable_path":"/usr/local/libexec/privilege_authority_suite","action_id":"org.freedesktop.policykit.exec","argv1":"/usr/local/libexec/privilege_authority_suite"}]}\n' "$source_digest" >"$review"
    review_digest=$(sha256sum "$review" | awk '{print $1}')
    [[ $source_digest =~ ^[0-9a-f]{64}$ && $review_digest =~ ^[0-9a-f]{64}$ ]]
    if [[ $one_request == true ]]; then authority_one_phase profile_measured; fi
    printf 'version=1\nsource_tree_sha256=%s\nreview_evidence_sha256=%s\nmapping=/usr/local/libexec/privilege_authority_suite|org.freedesktop.policykit.exec|/usr/local/libexec/privilege_authority_suite\n' "$source_digest" "$review_digest" >"$enrollment"
    local capture_output profile_id image_digest verity_digest
    capture_output=$(/usr/local/libexec/privilege_policy_suite capture "$image" "$enrollment" "$review")
    profile_id=$(printf '%s\n' "$capture_output" | sed -n 's/.* profile_sha256=\([0-9a-f]\{128\}\)$/\1/p')
    image_digest=$(printf '%s\n' "$capture_output" | sed -n 's/.* image_sha256=\([0-9a-f]\{64\}\) .*/\1/p')
    verity_digest=$(printf '%s\n' "$capture_output" | sed -n 's/.* verity_sha256=\([0-9a-f]\{64\}\) .*/\1/p')
    [[ $profile_id =~ ^[0-9a-f]{128}$ && $image_digest =~ ^[0-9a-f]{64}$ && $verity_digest =~ ^[0-9a-f]{64}$ ]]
    printf '{"inventory_sha256":"0000000000000000000000000000000000000000000000000000000000000000","profile":{"image_sha256":"%s","profile":"verified","profile_id":"%s","source_tree_sha256":"%s","verity_sha256":"%s"},"review_sha256":"%s","source_tree_sha256":"%s","state":"pending-activation"}\n' "$image_digest" "$profile_id" "$source_digest" "$verity_digest" "$review_digest" "$source_digest" >"$manifest"
    chmod 0600 "$manifest"
    printf 'version=1\nuid=0\nuid=1000\n' >"$administrator_enrollment"
    chmod 0600 "$administrator_enrollment"
    rm -f -- /run/omarchy-privilege-broker/broker.sock
    /usr/bin/python3 - <<'PY' >/run/omarchy-privilege-lab/broker.log 2>&1 &
import grp
import os
import socket

path = "/run/omarchy-privilege-broker/broker.sock"
with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
    listener.bind(path)
    os.chown(path, 0, grp.getgrnam("wheel").gr_gid)
    os.chmod(path, 0o660)
    listener.listen(16)
    while True:
        connection, _ = listener.accept()
        connection.close()
PY
    listener_pid=$!
    for _ in {1..400}; do
        test -S /run/omarchy-privilege-broker/broker.sock && break
        kill -0 "$listener_pid"
        sleep 0.025
    done
    test -S /run/omarchy-privilege-broker/broker.sock
    if [[ $one_request == true ]]; then authority_one_phase native_started; fi
    local run_mode=run
    if [[ $one_request == true ]]; then run_mode=run-one; fi
    if [[ $admission == admission ]]; then run_mode=run-admission; fi
    if [[ $lifecycle_phase == lifecycle-* ]]; then run_mode="run-$lifecycle_phase"; fi
    if [[ $lifecycle_phase == timing ]]; then run_mode=run-timing; fi
    if [[ $lifecycle_phase == seat-loss ]]; then run_mode=run-seat-loss; fi
    if [[ $lifecycle_phase == multiple ]]; then run_mode=run-multiple; fi
    if [[ $lifecycle_phase == seat-death ]]; then run_mode=run-seat-death; fi
    if [[ $lifecycle_phase == reverse ]]; then run_mode=run-reverse; fi
    if [[ $admission == admission ]]; then
        requester_origin_marker=$(mktemp /run/omarchy-privilege-lab/requester-origin-markers.XXXXXXXX)
        test "$(stat -c '%u:%a' "$requester_origin_marker")" = 0:600
        exec 3<>"$requester_origin_marker"
        exec {requester_origin_reader}<"$requester_origin_marker"
        rm -f -- "$requester_origin_marker"
        if /usr/local/libexec/privilege_requester_origin_proof_test --guest \
            >/run/omarchy-privilege-lab/requester-origin-proof.log 2>&1; then
            requester_origin_status=0
        else
            requester_origin_status=$?
        fi
        if ((requester_origin_status != 0)); then
            exec 3>&-
            exec {requester_origin_reader}<&-
            printf 'requester_origin_proof_root_path exit=%s\n' "$requester_origin_status" >&2
            tail -n 50 /run/omarchy-privilege-lab/requester-origin-proof.log >&2
            tail -n 50 /run/omarchy-privilege-lab/requester-origin-proof.log >/dev/ttyS0
            kill "$listener_pid" || true
            wait "$listener_pid" || true
            return 1
        fi
        requester_origin_contents=$(cat <&"$requester_origin_reader")
        exec 3>&-
        exec {requester_origin_reader}<&-
        test "$requester_origin_contents" = "OMARCHY_PRIVILEGE_LAB requester_origin_proof_root_path passed"
        emit "requester_origin_proof_root_path passed"
    fi
    marker_file=$(mktemp /run/omarchy-privilege-lab/authority-markers.XXXXXXXX)
    test "$(stat -c '%u:%a' "$marker_file")" = 0:600
    exec 3<>"$marker_file"
    rm -f -- "$marker_file"
    local authority_log=/run/omarchy-privilege-lab/authority.log
    local authority_tail_pid=
    : >"$authority_log"
    if [[ $admission == admission ]]; then
        # The suite writes to a guest-local log. Stream its stages to serial so a hung run has
        # a precise last stage even when the suite never returns to print the log below.
        tail -n +1 --follow=name --retry --sleep-interval=0.2 "$authority_log" >/dev/ttyS0 &
        authority_tail_pid=$!
    fi
    if OMARCHY_PRIVILEGE_POLICY_DIAGNOSTIC=1 \
        /usr/local/libexec/privilege_authority_suite "$run_mode" "$image" "$enrollment" "$review" "$administrator_enrollment" \
        "$public_blob" >"$authority_log" 2>&1; then
        native_status=0
    else
        native_status=$?
    fi
    if [[ -n $authority_tail_pid ]]; then
        kill "$authority_tail_pid" 2>/dev/null || true
        wait "$authority_tail_pid" 2>/dev/null || true
    fi
    if ((native_status != 0)); then
        exec 3>&-
        printf 'authority_one_native exit=%s\n' "$native_status" >&2
        if [[ $admission == admission ]]; then
            tail -n 50 /run/omarchy-privilege-lab/authority.log >&2
            grep -F 'authority route rpc stage=' /run/omarchy-privilege-lab/authority.log >&2 || true
            tail -n 50 /run/omarchy-privilege-lab/authority.log >/dev/ttyS0
        else
            tail -n 50 /run/omarchy-privilege-lab/authority.log >&2
            tail -n 50 /run/omarchy-privilege-lab/authority.log >/dev/ttyS0
            tail -n 50 /run/omarchy-privilege-policy-transition.log >&2
            tail -n 50 /run/omarchy-privilege-policy-transition.log >/dev/ttyS0
        fi
        if [[ $lifecycle_phase == lifecycle-* ]]; then lifecycle_polkit_start_diagnostics; fi
        kill "$listener_pid" || true
        wait "$listener_pid" || true
        return 1
    fi
    marker_suite=authority
    if [[ $one_request == true ]]; then marker_suite=authority-one; fi
    if [[ $admission == admission ]]; then marker_suite=authority-admission; fi
    if [[ $lifecycle_phase == lifecycle-* ]]; then marker_suite=$lifecycle_phase; fi
    if [[ $lifecycle_phase == timing ]]; then marker_suite=authority-timing; fi
    if [[ $lifecycle_phase == seat-loss ]]; then marker_suite=authority-seat-loss; fi
    if [[ $lifecycle_phase == multiple ]]; then marker_suite=authority-multiple; fi
    if [[ $lifecycle_phase == seat-death ]]; then marker_suite=authority-seat-death; fi
    if [[ $lifecycle_phase == reverse ]]; then marker_suite=authority-reverse; fi
    if ! lab_relay_native_assertions "$marker_suite" /proc/self/fd/3; then
        exec 3>&-
        printf '%s native FD3 marker channel was incomplete or malformed\n' "$marker_suite" >&2
        tail -n 50 /run/omarchy-privilege-lab/authority.log >&2
        tail -n 50 /run/omarchy-privilege-lab/authority.log >/dev/ttyS0
        kill "$listener_pid" || true
        wait "$listener_pid" || true
        return 1
    fi
    exec 3>&-
    sed -n '1,64p' /run/omarchy-privilege-lab/authority.log
    kill "$listener_pid"
    wait "$listener_pid" || true
    if [[ $lifecycle_phase == lifecycle-* ]]; then
        emit "authority_lifecycle_${lifecycle_phase#lifecycle-}_phase_passed"
    elif [[ $lifecycle_phase == timing || $lifecycle_phase == seat-loss || $lifecycle_phase == multiple || $lifecycle_phase == seat-death || $lifecycle_phase == reverse ]]; then
        :
    elif [[ $admission == admission ]]; then
        test "$(sha256sum /var/lib/omarchy-privilege-lab/admission-public-blob | awk '{print $1}')" = "$(awk '$2 == "admission-public-blob" { print $1 }' /run/omarchy-privilege-lab-authority-admission-seed.sha256)"
        (cd /var/lib/omarchy-privilege-lab/crypto && sha256sum --check --status key-inputs.sha256)
        emit "authority-admission passed"
    elif [[ $one_request == true ]]; then
        (cd /var/lib/omarchy-privilege-lab/crypto && sha256sum --check --status key-inputs.sha256)
        emit "authority-one passed"
    else
        emit "authority passed"
    fi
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

policy_source_directories() {
    printf '%s\n' \
        /etc/polkit-1/actions \
        /etc/polkit-1/rules.d \
        /run/polkit-1/actions \
        /run/polkit-1/rules.d \
        /usr/local/share/polkit-1/actions \
        /usr/local/share/polkit-1/rules.d \
        /usr/share/polkit-1/actions \
        /usr/share/polkit-1/rules.d
}

stage_crypto_from_seed() {
    local seed_mount=$1 staged_root=/opt/omarchy-privilege-crypto source expected actual
    local source_manifest_hash seed_manifest_hash
    test -f "$seed_mount/crypto-source.sha256"
    test -f "$seed_mount/crypto-seed.sha256"
    test "$(wc -l <"$seed_mount/crypto-seed.sha256")" -gt 800
    crypto_verify_seed_inventory "$seed_mount"
    (cd "$seed_mount" && sha256sum --check --status crypto-seed.sha256)
    test "$(sha256sum "$0" | awk '{print $1}')" = "$(sha256sum "$seed_mount/guest-run.sh" | awk '{print $1}')"
    source_manifest_hash=$(sha256sum "$seed_mount/crypto-source.sha256" | awk '{print $1}')
    seed_manifest_hash=$(sha256sum "$seed_mount/crypto-seed.sha256" | awk '{print $1}')
    source="$staged_root/openssh-10.6p1"
    expected=47f321096c6163850d5b0827810b8cde8f98e2ab16f329503f8f18959e02f07e
    rm -rf -- "$staged_root"
    install --directory --mode 0755 "$staged_root"
    cp -a "$seed_mount/repository/." "$staged_root/"
    cp -a "$seed_mount/openssh-10.6p1" "$source"
    test -z "$(find "$staged_root" -type l -print -quit)"
    actual=$(cd "$source" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum)
    test "${actual%% *}" = "$expected"
    chown -R root:root "$staged_root"
    install --mode 0600 "$seed_mount/crypto-seed.sha256" /run/omarchy-privilege-lab-crypto-seed.sha256
    crypto_verify_installed
    emit "crypto_source_manifest_sha256=$source_manifest_hash"
    emit "crypto_seed_manifest_sha256=$seed_manifest_hash"
    emit "crypto_seed_installed_verified"
}

crypto_verify_seed_inventory() {
    local seed_mount=$1 line name path relative parent
    local -A expected=() directories=([.]=1)
    local -a paths=()
    for name in meta-data user-data omarchy-privilege-lab-crypto \
        crypto-source.sha256 crypto-seed.sha256; do
        expected[$name]=1
    done
    while IFS= read -r line; do
        [[ $line =~ ^([0-9a-f]{64})\ \ ([A-Za-z0-9_./-]+)$ ]] || return 1
        name=${BASH_REMATCH[2]}
        case $name in
            guest-run.sh|repository/*|openssh-10.6p1/*) ;;
            *) return 1 ;;
        esac
        [[ $name != *..* && ! ${expected[$name]+present} ]] || return 1
        expected[$name]=1
    done <"$seed_mount/crypto-seed.sha256"
    for name in "${!expected[@]}"; do
        parent=${name%/*}
        while [[ $parent != "$name" ]]; do
            directories[$parent]=1
            name=$parent
            parent=${name%/*}
        done
    done
    mapfile -d '' -t paths < <(find "$seed_mount" -mindepth 1 -print0)
    for path in "${paths[@]}"; do
        relative=${path#"$seed_mount"/}
        if [[ -L $path ]]; then return 1; fi
        if [[ -f $path ]]; then
            [[ ${expected[$relative]+present} ]] || return 1
            unset 'expected[$relative]'
        elif [[ -d $path ]]; then
            [[ ${directories[$relative]+present} ]] || return 1
        else
            return 1
        fi
    done
    test "${#expected[@]}" -eq 0
}

crypto_verify_installed_inventory() {
    local staged_root=$1 manifest=$2 mode=$3 line name relative path parent
    local -A expected=() directories=([.]=1)
    local -a paths=()
    [[ $mode == before || $mode == after ]] || return 1
    while IFS= read -r line; do
        [[ $line =~ ^([0-9a-f]{64})\ \ ([A-Za-z0-9_./-]+)$ ]] || return 1
        name=${BASH_REMATCH[2]}
        case $name in
            guest-run.sh) continue ;;
            repository/*) relative=${name#repository/} ;;
            openssh-10.6p1/*) relative=$name ;;
            *) return 1 ;;
        esac
        [[ $relative != *..* && ! ${expected[$relative]+present} ]] || return 1
        expected[$relative]=1
    done <"$manifest"
    for name in "${!expected[@]}"; do
        parent=${name%/*}
        while [[ $parent != "$name" ]]; do
            directories[$parent]=1
            name=$parent
            parent=${name%/*}
        done
    done
    mapfile -d '' -t paths < <(find "$staged_root" -mindepth 1 -print0)
    for path in "${paths[@]}"; do
        relative=${path#"$staged_root"/}
        if [[ -L $path ]]; then return 1; fi
        if [[ $mode == after ]]; then
            case $relative in
                .privilege-build|.privilege-build/*) continue ;;
                production-frame) [[ -f $path ]] || return 1; continue ;;
            esac
        fi
        if [[ -f $path ]]; then
            [[ ${expected[$relative]+present} ]] || return 1
            unset 'expected[$relative]'
        elif [[ -d $path ]]; then
            [[ ${directories[$relative]+present} ]] || return 1
        else
            return 1
        fi
    done
    test "${#expected[@]}" -eq 0
}

crypto_verify_installed() {
    local manifest=/run/omarchy-privilege-lab-crypto-seed.sha256
    local staged_root=/opt/omarchy-privilege-crypto mode=${1:-before}
    local line digest name installed count=0
    test -f "$manifest" && test ! -L "$manifest"
    while IFS= read -r line; do
        [[ $line =~ ^([0-9a-f]{64})\ \ ([A-Za-z0-9_./-]+)$ ]] || return 1
        digest=${BASH_REMATCH[1]}
        name=${BASH_REMATCH[2]}
        case $name in
            guest-run.sh) installed=/usr/local/libexec/omarchy-privilege-lab-guest ;;
            repository/*) installed="/opt/omarchy-privilege-crypto/${name#repository/}" ;;
            openssh-10.6p1/*) installed="/opt/omarchy-privilege-crypto/$name" ;;
            *) return 1 ;;
        esac
        [[ $name != *..* ]]
        test -f "$installed" && test ! -L "$installed"
        test "$(sha256sum "$installed" | awk '{print $1}')" = "$digest"
        ((count += 1))
    done <"$manifest"
    test "$count" -gt 800
    crypto_verify_installed_inventory "$staged_root" "$manifest" "$mode"
}

crypto_verify_built_artifacts() {
    local root=$1 mode output manifest line digest name count
    local -A seen=()
    for mode in proof production; do
        output="$root/.privilege-build/crypto/guest-$mode"
        manifest="$output/artifacts.sha256"
        test -f "$manifest" && test ! -L "$manifest"
        count=0
        seen=()
        while IFS= read -r line; do
            [[ $line =~ ^([0-9a-f]{64})\ \ (privilege-sign|privilege-verify|privilege-broker-sign|manifest\.json)$ ]] || return 1
            digest=${BASH_REMATCH[1]}
            name=${BASH_REMATCH[2]}
            [[ ! ${seen[$name]+present} ]] || return 1
            seen[$name]=1
            test -f "$output/$name" && test ! -L "$output/$name"
            test "$(sha256sum "$output/$name" | awk '{print $1}')" = "$digest"
            ((count += 1))
        done <"$manifest"
        test "$count" -eq 4 && test "${#seen[@]}" -eq 4
    done
}

stage_policy_from_seed() {
    local seed_mount=$1
    local source_manifest_hash seed_manifest_hash
    test -f "$seed_mount/policy-seed.sha256"
    test -f "$seed_mount/policy-source.sha256"
    test "$(wc -l <"$seed_mount/policy-seed.sha256")" -eq 4
    (cd "$seed_mount" && sha256sum --check --status policy-seed.sha256)
    source_manifest_hash=$(sha256sum "$seed_mount/policy-source.sha256" | awk '{print $1}')
    seed_manifest_hash=$(sha256sum "$seed_mount/policy-seed.sha256" | awk '{print $1}')
    test "$(sha256sum "$0" | awk '{print $1}')" = "$(sha256sum "$seed_mount/guest-run.sh" | awk '{print $1}')"
    test -f "$seed_mount/policy-suite"
    test -f "$seed_mount/policy-transition"
    test -f "$seed_mount/pending-auth-agent"
    install --mode 0755 "$seed_mount/pending-auth-agent" /usr/local/libexec/privilege_pending_auth_agent
    install --directory --mode 0755 /usr/lib/omarchy-privilege
    install --mode 0755 "$seed_mount/policy-suite" /usr/local/libexec/privilege_policy_suite
    install --owner root --group root --mode 0755 "$seed_mount/policy-transition" \
        /usr/lib/omarchy-privilege/policy-transition
    install --mode 0600 "$seed_mount/policy-seed.sha256" /run/omarchy-privilege-lab-policy-seed.sha256
    policy_verify_installed
    emit "policy_source_manifest_sha256=$source_manifest_hash"
    emit "policy_seed_manifest_sha256=$seed_manifest_hash"
}

policy_verify_installed() {
    local manifest=/run/omarchy-privilege-lab-policy-seed.sha256 name path expected actual
    for name in guest-run.sh policy-suite pending-auth-agent policy-transition; do
        case $name in
            guest-run.sh) path=/usr/local/libexec/omarchy-privilege-lab-guest ;;
            policy-suite) path=/usr/local/libexec/privilege_policy_suite ;;
            pending-auth-agent) path=/usr/local/libexec/privilege_pending_auth_agent ;;
            policy-transition) path=/usr/lib/omarchy-privilege/policy-transition ;;
        esac
        expected=$(awk -v name="$name" '$2 == name { print $1 }' "$manifest")
        [[ $expected =~ ^[0-9a-f]{64}$ ]]
        actual=$(sha256sum "$path" | awk '{print $1}')
        test "$actual" = "$expected"
    done
}

policy_authority_identity() {
    local owner pid
    systemctl status polkit.service --no-pager >&2
    owner=$(busctl --system call org.freedesktop.DBus /org/freedesktop/DBus \
        org.freedesktop.DBus GetNameOwner s org.freedesktop.PolicyKit1 | awk '{ print $2 }' | tr -d '"')
    pid=$(busctl --system call org.freedesktop.DBus /org/freedesktop/DBus \
        org.freedesktop.DBus GetConnectionUnixProcessID s "$owner" | awk '{ print $2 }')
    [[ $owner =~ ^:[0-9]+\.[0-9]+$ && $pid =~ ^[1-9][0-9]*$ ]]
    test "$(readlink -f "/proc/$pid/exe")" = /usr/lib/polkit-1/polkitd
    printf '%s %s %s %s\n' "$owner" "$pid" "$(awk '{print $22}' "/proc/$pid/stat")" \
        "$(readlink "/proc/$pid/ns/mnt")"
}

policy() {
    local data_device data_mount=/mnt/omarchy-privilege-lab-data image_root=/run/omarchy-policy-image
    local snapshot_root=/mnt/omarchy-privilege-lab-data/policy-root
    local image=/mnt/omarchy-privilege-lab-data/policy.squashfs
    local dropin=/etc/systemd/system/polkit.service.d/50-omarchy-policy-snapshot.conf
    local directory relative source target symlink target_path source_real image_digest verity_digest fstype
    local owner pid start_identity mount_namespace sleep_pid live_uid native_suite maintenance_pid
    local resumed=false
    local enrollment review source_digest review_digest capture_output recapture_output activation_output invalid_enrollment invalid_error
    local absent_directory escaping_symlink_error retaining_error ambiguous_error ambiguous_enrollment stale_error stale_output kernel_release
    require_lab_guest
    test "$(id -u)" = 0
    trap 'emit "policy error line=$LINENO"; cat /run/omarchy-privilege-lab-auth/agent.log /run/omarchy-privilege-policy-transition.log 2>/dev/null || true; systemctl poweroff' ERR
    native_suite=/usr/local/libexec/privilege_policy_suite
    enrollment=/etc/omarchy-privilege/policy-enrollment-v1
    review=/etc/omarchy-privilege/policy-review-v1
    kernel_release=$(uname -r)
    emit "kernel_release=$kernel_release"
    test -f /var/lib/omarchy-privilege-lab-prepared
    test "$(pacman -Q polkit | awk '{print $2}')" = 128-1
    test "$(id -u ntw)" = 1000
    # Observe the reboot state before any cleanup or service restart can hide it.
    if test -f /var/lib/omarchy-privilege-lab/resume-policy; then
        test ! -e /run/omarchy-privilege/authority-instance-v1
        test ! -e "$dropin"
        test ! -e /run/systemd/system/polkit.service.d/50-omarchy-policy-snapshot.conf
        if mountpoint -q "$image_root"; then return 1; fi
        emit "reboot_did_not_restore_snapshot_authority"
    fi
    rm -f -- "$dropin" /run/systemd/system/polkit.service.d/50-omarchy-policy-snapshot.conf
    systemctl daemon-reload
    systemctl restart polkit.service
    mountpoint -q "$image_root" && umount "$image_root"
    install --directory --mode 0755 /etc/polkit-1/actions /run/polkit-1/actions /run/polkit-1/rules.d \
        /usr/local/share/polkit-1/actions
    absent_directory=/usr/local/share/polkit-1/rules.d
    if test -e "$absent_directory"; then
        rmdir "$absent_directory"
    fi
    test ! -e "$absent_directory"
    install --mode 0644 /dev/stdin /usr/share/polkit-1/actions/org.omarchy.privilege-lab.denied.policy <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<policyconfig><action id="org.omarchy.privilege-lab.denied"><description>deny proof</description><message>deny proof</message><defaults><allow_any>no</allow_any><allow_inactive>auth_admin</allow_inactive><allow_active>auth_admin</allow_active></defaults><annotate key="org.freedesktop.policykit.exec.path">/usr/local/libexec/omarchy-privilege-lab-id-u</annotate><annotate key="org.freedesktop.policykit.exec.argv1">denied</annotate></action></policyconfig>
EOF
    install --mode 0755 /dev/stdin /usr/local/libexec/omarchy-privilege-lab-sleep <<'EOF'
#!/usr/bin/env bash
test "$(id -u)" = 0
printf 'root command started\n' >/run/omarchy-privilege-lab-auth/command-started
while ! test -f /run/omarchy-privilege-lab-auth/finish-command; do sleep 0.05; done
printf 'root command finished\n' >/run/omarchy-privilege-lab-auth/command-finished
EOF
    install --mode 0644 /dev/stdin /usr/share/polkit-1/actions/org.omarchy.privilege-lab.sleep.policy <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<policyconfig><action id="org.omarchy.privilege-lab.sleep"><description>sleep proof</description><message>sleep proof</message><defaults><allow_any>no</allow_any><allow_inactive>no</allow_inactive><allow_active>auth_admin</allow_active></defaults><annotate key="org.freedesktop.policykit.exec.path">/usr/local/libexec/omarchy-privilege-lab-sleep</annotate></action></policyconfig>
EOF
    install --mode 0644 /dev/stdin /etc/polkit-1/rules.d/48-omarchy-privilege-lab-sleep.rules <<'EOF'
polkit.addRule(function(action, subject) {
    if (action.id == "org.omarchy.privilege-lab.sleep" && subject.user == "ntw") {
        return polkit.Result.AUTH_ADMIN;
    }
});
polkit.addAdminRule(function(action, subject) {
    if (action.id == "org.omarchy.privilege-lab.sleep") { return ["unix-user:root"]; }
});
EOF
    install --mode 0644 /dev/stdin /usr/local/share/polkit-1/actions/org.omarchy.privilege-lab.retained.policy <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<policyconfig><action id="org.omarchy.privilege-lab.retained"><description>retained local action</description><message>retained local action</message><defaults><allow_any>no</allow_any><allow_inactive>auth_admin</allow_inactive><allow_active>auth_admin</allow_active></defaults></action></policyconfig>
EOF
    install --directory --mode 0700 "$data_mount" "$image_root" /var/lib/omarchy-privilege-lab
    data_device=$(guest_data_device)
    mount "$data_device" "$data_mount"
    if test -f /var/lib/omarchy-privilege-lab/resume-policy; then
        resumed=true
        test ! -e /run/omarchy-privilege/authority-instance-v1
        image_digest=$(sha256sum "$image" | awk '{print $1}')
        verity_digest=$(fsverity measure "$image" | grep -Eo '[0-9a-f]{64}' | tail -n 1)
        "$native_suite" activate-reboot "$image" "$enrollment" "$review"
        test ! -e /run/omarchy-privilege/authority-instance-v1
        emit "reboot_requires_fresh_capture passed"
        rm -f /var/lib/omarchy-privilege-lab/resume-policy
    else
        rm -f /etc/polkit-1/rules.d/00-live-host-edit.rules /etc/polkit-1/rules.d/98-live-host-edit.rules
    rm -rf -- "$snapshot_root"
    rm -f -- "$image"
    install --directory --mode 0700 "$snapshot_root"
    : >"$snapshot_root/.nobackup"
    chmod 0600 "$snapshot_root/.nobackup"
    while IFS= read -r directory; do
        relative=${directory#/}
        target="$snapshot_root/$relative"
        install --directory --mode 0755 "$target"
        if test ! -e "$directory"; then
            test -z "$(find "$target" -mindepth 1 -print -quit)"
            continue
        fi
        source_real=$(readlink -f "$directory")
        test "$source_real" = "$directory"
        while IFS= read -r symlink; do
            target_path=$(readlink -f "$symlink")
            case $target_path in
                "$directory"/*) ;;
                *) emit "escaping_symlink_refused passed"; exit 65 ;;
            esac
        done < <(find "$directory" -type l -print)
        cp -a "$directory/." "$target/"
    done < <(policy_source_directories)
    chmod -R a+rX "$snapshot_root/etc/polkit-1" "$snapshot_root/run/polkit-1" \
        "$snapshot_root/usr/local/share/polkit-1" "$snapshot_root/usr/share/polkit-1"
    test "$(policy_source_directories | wc -l)" = 8
    install --mode 0644 /dev/stdin "$snapshot_root/etc/polkit-1/rules.d/99-omarchy-privilege-lab-deny.rules" <<'EOF'
polkit.addRule(function(action, subject) {
    if (action.id == "org.omarchy.privilege-lab.denied") {
        return polkit.Result.NO;
    }
});
EOF
    mksquashfs "$snapshot_root" "$image" -noappend -all-root -quiet
    image_digest=$(sha256sum "$image" | awk '{print $1}')
    fsverity enable --block-size=1024 "$image"
    verity_digest=$(fsverity measure "$image" | grep -Eo '[0-9a-f]{64}' | tail -n 1)
    [[ $image_digest =~ ^[0-9a-f]{64}$ && $verity_digest =~ ^[0-9a-f]{64}$ ]]
    if printf 'corrupt' >>"$image" 2>/dev/null; then
        emit "corrupt_image_refuses failed"
        return 1
    fi
    native_suite=/usr/local/libexec/privilege_policy_suite
    enrollment=/etc/omarchy-privilege/policy-enrollment-v1
    review=/etc/omarchy-privilege/policy-review-v1
    install --directory --mode 0700 /etc/omarchy-privilege
    printf 'reviewed immutable stock policy profile\n' >"$review"
    chmod 0600 "$review"
    : >"$enrollment"
    chmod 0600 "$enrollment"
    source_digest=$("$native_suite" measure "$image" "$enrollment" "$review" | sed -n 's/^source_tree_sha256=\([0-9a-f]\{64\}\)$/\1/p')
    review_digest=$(sha256sum "$review" | awk '{print $1}')
    [[ $source_digest =~ ^[0-9a-f]{64}$ && $review_digest =~ ^[0-9a-f]{64}$ ]]
    printf 'version=1\nsource_tree_sha256=%s\nreview_evidence_sha256=%s\nmapping=/usr/local/libexec/omarchy-privilege-lab-id-u|org.freedesktop.policykit.exec|proof\n' "$source_digest" "$review_digest" >"$enrollment"
    invalid_enrollment=/etc/omarchy-privilege/policy-enrollment-blank-argv1
    invalid_error=/run/omarchy-privilege-blank-argv1.err
    printf 'version=1\nsource_tree_sha256=%s\nreview_evidence_sha256=%s\nmapping=/usr/local/libexec/omarchy-privilege-lab-id-u|org.freedesktop.policykit.exec|\n' "$source_digest" "$review_digest" >"$invalid_enrollment"
    chmod 0600 "$invalid_enrollment"
    if "$native_suite" capture "$image" "$invalid_enrollment" "$review" 2>"$invalid_error"; then
        return 1
    fi
    grep -qx 'error=unsupported_operation' "$invalid_error"
    capture_output=$("$native_suite" capture "$image" "$enrollment" "$review")
    [[ $capture_output =~ ^capture=ok\ source_tree_sha256=[0-9a-f]{64}\ image_sha256=[0-9a-f]{64}\ verity_sha256=[0-9a-f]{64}\ profile_sha256=[0-9a-f]{128}$ ]]
    emit "absent_sources_are_empty_layers passed"
    escaping_symlink_error=/run/omarchy-privilege-escaping-symlink.err
    ln -s /etc/passwd /etc/polkit-1/actions/zz-omarchy-privilege-lab-escaping.policy
    if "$native_suite" capture "$image" "$enrollment" "$review" 2>"$escaping_symlink_error"; then
        rm -f -- /etc/polkit-1/actions/zz-omarchy-privilege-lab-escaping.policy
        return 1
    fi
    rm -f -- /etc/polkit-1/actions/zz-omarchy-privilege-lab-escaping.policy
    grep -qx 'error=unsupported_operation' "$escaping_symlink_error"
    emit "escaping_symlink_refused passed"
    retaining_error=/run/omarchy-privilege-retaining-profile.err
    install --mode 0644 /dev/stdin /etc/polkit-1/rules.d/96-omarchy-privilege-lab-retaining.rules <<'EOF'
polkit.addRule(function(action, subject) {
    return polkit.Result._KEEP;
});
EOF
    if "$native_suite" capture "$image" "$enrollment" "$review" 2>"$retaining_error"; then
        rm -f -- /etc/polkit-1/rules.d/96-omarchy-privilege-lab-retaining.rules
        return 1
    fi
    rm -f -- /etc/polkit-1/rules.d/96-omarchy-privilege-lab-retaining.rules
    grep -qx 'error=unsupported_operation' "$retaining_error"
    emit "retained_or_dynamic_profile_refused passed"
    ambiguous_enrollment=/etc/omarchy-privilege/policy-enrollment-ambiguous-mapping
    ambiguous_error=/run/omarchy-privilege-ambiguous-mapping.err
    printf 'version=1\nsource_tree_sha256=%s\nreview_evidence_sha256=%s\nmapping=/usr/local/libexec/omarchy-privilege-lab-id-u|org.freedesktop.policykit.exec|proof\nmapping=/usr/local/libexec/omarchy-privilege-lab-id-u|org.freedesktop.policykit.exec|proof\n' "$source_digest" "$review_digest" >"$ambiguous_enrollment"
    chmod 0600 "$ambiguous_enrollment"
    if "$native_suite" capture "$image" "$ambiguous_enrollment" "$review" 2>"$ambiguous_error"; then
        return 1
    fi
    grep -qx 'error=unsupported_operation' "$ambiguous_error"
    emit "ambiguous_exec_mapping_refused passed"
    "$native_suite" activate-forged "$image" "$enrollment" "$review" | grep -qx 'forged_manifest_refused=ok'
    recapture_output=$("$native_suite" capture "$image" "$enrollment" "$review")
    test "$capture_output" = "$recapture_output"
    stale_error=/run/omarchy-privilege-stale-capture.err
    if ! stale_output=$("$native_suite" activate-stale "$image" "$enrollment" "$review" 2>"$stale_error"); then
        cat "$stale_error" >&2 || true
        cat /run/omarchy-privilege-policy-transition.log >&2 || true
        return 1
    fi
    printf '%s\n' "$stale_output" | grep -qx 'stale_capture_refused=ok'
    emit "reenable_requires_new_snapshot passed"
    "$native_suite" capture-reboot "$image" "$enrollment" "$review"
    fi
    if ! activation_output=$("$native_suite" activate "$image" "$enrollment" "$review"); then
        cat /run/omarchy-privilege-policy-transition.log >&2 || true
        systemctl status polkit.service --no-pager >&2 || true
        journalctl --unit polkit.service --no-pager --lines 40 >&2 || true
        return 1
    fi
    [[ $activation_output =~ ^activation=ok\ pid=[1-9][0-9]*\ start=[1-9][0-9]*\ mount_namespace=[1-9][0-9]*\ bus_owner=:[0-9]+\.[0-9]+$ ]]
    activation_pid=${activation_output#activation=ok pid=}
    activation_pid=${activation_pid%% *}
    test "$("$native_suite" load-active)" = "active_instance=ok pid=$activation_pid"
    if [[ $resumed == false ]]; then
        touch /var/lib/omarchy-privilege-lab/resume-policy
        emit "policy reboot_required"
        return 0
    fi
    read -r owner pid start_identity mount_namespace < <(policy_authority_identity)
    for directory in $(policy_source_directories); do
        # The proof removes /usr/local/share/polkit-1/rules.d. A missing path is
        # not a squashfs mount; findmnt fails on it and would abort this proof.
        if ! nsenter --target "$pid" --mount -- test -e "$directory"; then
            continue
        fi
        fstype=$(nsenter --target "$pid" --mount -- findmnt --noheadings --output FSTYPE --target "$directory" | tr -d '[:space:]')
        test -n "$fstype"
        test "$fstype" != squashfs
    done
    nsenter --target "$pid" --mount -- /usr/bin/pkaction --action-id org.omarchy.privilege-lab.retained --verbose | grep -q 'retained local action'
    emit "unrelated_retained_local_actions_preserved passed"
    if runuser -u ntw -- /usr/bin/pkexec --disable-internal-agent /usr/local/libexec/omarchy-privilege-lab-id-u denied; then
        emit "policy_denials_and_admins_survive failed"
        return 1
    fi
    pkaction --action-id org.omarchy.privilege-lab.denied --verbose >&2
    pkaction --action-id org.omarchy.privilege-lab.denied --verbose | grep -q auth_admin
    rm -rf /run/omarchy-privilege-lab-auth
    install --directory --mode 0700 /run/omarchy-privilege-lab-auth
    : >/run/omarchy-privilege-lab-auth/.nobackup
    /usr/local/libexec/privilege_pending_auth_agent >/run/omarchy-privilege-lab-auth/agent.log 2>&1 &
    sleep_pid=$!
    for _ in {1..400}; do
        test -f /run/omarchy-privilege-lab-auth/pending && break
        kill -0 "$sleep_pid"
        sleep 0.025
    done
    test -f /run/omarchy-privilege-lab-auth/pending
    test ! -e /run/omarchy-privilege-lab-auth/command-started
    grep -q '^BeginAuthentication action=org.omarchy.privilege-lab.sleep sender=' /run/omarchy-privilege-lab-auth/agent.log
    emit "stock_authentication_pending_observed passed"
    install --mode 0644 /dev/stdin /etc/polkit-1/rules.d/00-live-host-edit.rules <<'EOF'
polkit.addRule(function(action, subject) {
    if (action.id == "org.omarchy.privilege-lab.sleep") { return polkit.Result.NO; }
});
EOF
    test -e "/proc/$pid/root/etc/polkit-1/rules.d/00-live-host-edit.rules"
    "$native_suite" maintenance >/run/omarchy-privilege-lab-auth/maintenance.log 2>&1 &
    maintenance_pid=$!
    for _ in {1..400}; do
        test "$(cat /var/lib/omarchy-privilege/mode)" = maintenance && break
        kill -0 "$maintenance_pid"
        sleep 0.025
    done
    test "$(cat /var/lib/omarchy-privilege/mode)" = maintenance
    sleep 0.2
    kill -0 "$maintenance_pid"
    test -e /run/omarchy-privilege/authority-instance-v1
    test ! -e /run/omarchy-privilege-lab-auth/command-started
    test "$(busctl --system call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus GetNameOwner s org.freedesktop.PolicyKit1)" = "s \"$owner\""
    emit "maintenance blocked_on_pending_auth"
    touch /run/omarchy-privilege-lab-auth/approve
    wait "$maintenance_pid"
    grep -qx 'maintenance=ok' /run/omarchy-privilege-lab-auth/maintenance.log
    test -e /run/omarchy-privilege-lab-auth/command-started
    test -e /run/omarchy-privilege-lab-auth/resolved
    test ! -e /run/omarchy-privilege-lab-auth/command-finished
    kill -0 "$sleep_pid"
    cat /run/omarchy-privilege-lab-auth/agent.log
    emit "maintenance returned_before_command_end"
    touch /run/omarchy-privilege-lab-auth/finish-command
    wait "$sleep_pid"
    test -e /run/omarchy-privilege-lab-auth/command-finished
    test "$(cat /var/lib/omarchy-privilege/mode)" = maintenance
    test ! -e /run/omarchy-privilege/authority-instance-v1
    if "$native_suite" load-active >/run/omarchy-privilege-lab-auth/load-after-maintenance.log 2>&1; then
        return 1
    fi
    emit "active_instance_reload_verified passed"
    if runuser -u ntw -- /usr/bin/pkexec --disable-internal-agent /usr/local/libexec/omarchy-privilege-lab-sleep; then
        emit "live_host_deny_failed"
        return 1
    fi
    emit "live_host_edit_denies_after_maintenance"
    install --mode 0755 /dev/stdin /usr/local/libexec/omarchy-privilege-lab-live-id-u <<'EOF'
#!/usr/bin/env bash
exec /usr/bin/id -u
EOF
    install --mode 0644 /dev/stdin /usr/share/polkit-1/actions/org.omarchy.privilege-lab.live-id-u.policy <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<policyconfig><action id="org.omarchy.privilege-lab.live-id-u"><description>live policy proof</description><message>live policy proof</message><defaults><allow_any>no</allow_any><allow_inactive>auth_admin</allow_inactive><allow_active>auth_admin</allow_active></defaults><annotate key="org.freedesktop.policykit.exec.path">/usr/local/libexec/omarchy-privilege-lab-live-id-u</annotate></action></policyconfig>
EOF
    install --mode 0644 /dev/stdin /etc/polkit-1/rules.d/97-omarchy-privilege-lab-live.rules <<'EOF'
polkit.addRule(function(action, subject) {
    if (action.id == "org.omarchy.privilege-lab.live-id-u" && subject.user == "ntw") {
        return polkit.Result.YES;
    }
});
EOF
    systemctl reset-failed polkit.service
    if ! systemctl restart polkit.service; then
        systemctl status polkit.service --no-pager >&2 || true
        journalctl --unit polkit.service --no-pager --lines 40 >&2 || true
        return 1
    fi
    live_uid=$(runuser -u ntw -- /usr/bin/pkexec --disable-internal-agent /usr/local/libexec/omarchy-privilege-lab-live-id-u)
    if [[ $live_uid != 0 ]]; then
        emit "maintenance_uses_live_policy failed"
        return 1
    fi
    emit "all_eight_sources_are_host_directories passed"
    emit "host_edit_is_visible_to_authority passed"
    emit "policy_denials_and_admins_survive passed"
    emit "corrupt_image_refuses passed"
    emit "verified_stock_authority_identity passed"
    emit "maintenance_waits_for_auth_not_command passed"
    emit "maintenance_uses_live_policy passed"
    emit "profile_image_digest=$image_digest"
    emit "profile_verity_digest=$verity_digest"
    emit "authority_pid=$pid"
    emit "authority_start_identity=$(printf '%064x' "$start_identity")"
    emit "authority_bus_owner=$owner"
    emit "authority_mount_namespace=$(sha256sum <<<"$mount_namespace" | awk '{print $1}')"
    emit "policy passed"
}

crypto_relay_assertions() {
    local output=$1 marker expected
    local -a checks=(
        only_up_and_uv_together_accepted invalid_shortened_utf8_before_pin
        enrolled_sk_application_verified modified_bound_invocation_refused
        broker_role_and_purpose_separated seat_inbox_controller_software_key_vectors
        seat_output_role_software_key_vectors
        proof_provider_manifest_accepted
        production_builtin_provider_is_internal
        production_manifest_rejects_proof_provider verifier_never_opens_authenticator
    )
    for marker in "${checks[@]}"; do
        expected="OMARCHY_PRIVILEGE_LAB $marker passed"
        test "$(grep -Fxc -- "$expected" "$output")" -eq 1
    done
    test "$(grep -Ec '^OMARCHY_PRIVILEGE_LAB [a-z0-9_]+ passed$' "$output")" -eq "${#checks[@]}"
    test "$(grep -c '^OMARCHY_PRIVILEGE_LAB ' "$output")" -eq "${#checks[@]}"
    # End any unfinished serial login prompt before the first proof record.
    printf '\n'
    emit "crypto_console_sync"
    emit "crypto_assertion_relay_begin"
    for marker in "${checks[@]}"; do
        emit "crypto_assertion $marker passed"
    done
}

crypto() {
    require_lab_guest
    test -f /var/lib/omarchy-privilege-lab-prepared
    crypto_verify_installed before
    local output=/run/omarchy-privilege-lab-crypto-output
    local status diagnostic last_check=none
    install --mode 0600 /dev/null "$output"
    status=0
    PYTHONDONTWRITEBYTECODE=1 PYTEST_ADDOPTS='-p no:cacheprovider' \
        OMARCHY_PRIVILEGE_CRYPTO_ROOT=/opt/omarchy-privilege-crypto \
        OMARCHY_PRIVILEGE_CRYPTO_SOURCE=/opt/omarchy-privilege-crypto/openssh-10.6p1 \
        /opt/omarchy-privilege-crypto/privilege/crypto/crypto_suite.sh >"$output" 2>&1 || status=$?
    if [[ $status -ne 0 ]]; then
        last_check=$(sed -n 's/^OMARCHY_PRIVILEGE_LAB \([a-z0-9_]*\) passed$/\1/p' "$output" | tail -n 1)
        if [[ -z $last_check ]]; then last_check=none; fi
        printf 'crypto suite failed exit=%s last_check=%s\n' "$status" "$last_check" >&2
        while IFS= read -r diagnostic; do
            printf 'crypto diagnostic: %s\n' "$diagnostic" >&2
        done < <(tail -n 100 -- "$output")
        return 1
    fi
    crypto_verify_built_artifacts /opt/omarchy-privilege-crypto
    crypto_relay_assertions "$output"
    emit "crypto passed"
}

case "${1:-}" in
    prepare|bootstrap|policy|crypto|scope|authority|interactive_scope|recovery_scope)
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
        printf 'usage: %s prepare|bootstrap|policy|crypto|scope|authority|interactive_scope|recovery_scope\n' "$0" >&2
        exit 64
        ;;
esac
