#!/usr/bin/env bash
# Guest-only setup and proof actions. This script never runs on the host.
set -euo pipefail

emit() {
    printf 'OMARCHY_PRIVILEGE_LAB %s\n' "$1"
}

prepare() {
    pacman -Sy --noconfirm
    pacman -S --needed --noconfirm polkit=127-3
    test "$(pacman -Q polkit | awk '{print $2}')" = "127-3"
    if ! id ntw >/dev/null 2>&1; then
        useradd --create-home --uid 1000 --groups wheel ntw
    fi
    test "$(id -u ntw)" = "1000"
    install --directory --mode 0755 /usr/local/libexec /etc/polkit-1/rules.d
    install --mode 0755 /dev/stdin /usr/local/libexec/omarchy-privilege-lab-id-u <<'EOF'
#!/usr/bin/env bash
exec /usr/bin/id -u
EOF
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
    package=$(find /var/cache/pacman/pkg -maxdepth 1 -name 'polkit-127-3-x86_64.pkg.tar.*' -type f -print -quit)
    test -n "$package"
    sha256sum "$package" | awk '{print "OMARCHY_PRIVILEGE_LAB package_sha256=" $1}'
    touch /var/lib/omarchy-privilege-lab-prepared
    emit "prepare passed"
}

bootstrap() {
    test -f /var/lib/omarchy-privilege-lab-prepared
    busctl --system status org.freedesktop.PolicyKit1 >/dev/null
    requester_uid=$(runuser -u ntw -- /usr/bin/id -u)
    root_uid=$(runuser -u ntw -- /usr/bin/pkexec --disable-internal-agent /usr/local/libexec/omarchy-privilege-lab-id-u)
    test "$requester_uid" = "1000"
    test "$root_uid" = "0"
    emit "real_setuid_transition passed"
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
        "$1"
        sync
        systemctl poweroff
        ;;
    *)
        printf 'usage: %s prepare|bootstrap\n' "$0" >&2
        exit 64
        ;;
esac
