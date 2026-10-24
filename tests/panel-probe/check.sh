#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
source="$root/privilege/panel-probe"
binary=${1:?missing binary}

if rg -n 'qs\.Commons|/usr/bin/sh|\bdd\b|FIFO|verified[[:space:]]*:' "$source"; then
    printf 'panel proof includes a user-owned import or reply trust path\n' >&2
    exit 1
fi
if rg -n 'file:|qrc:/home' "$source"; then
    printf 'panel proof loads mutable runtime QML or plugins\n' >&2
    exit 1
fi
rg -q 'setImportPathList\(' "$source/panel_probe.cpp"
rg -q 'qunsetenv\(' "$source/panel_probe.cpp"
for phase in approval pin touch queue wait retry cancelled failed; do
    output=$(env -u DISPLAY -u WAYLAND_DISPLAY -u QML_IMPORT_PATH -u QML2_IMPORT_PATH \
        -u QT_PLUGIN_PATH -u QT_QPA_PLATFORM_PLUGIN_PATH \
        QT_QPA_PLATFORM=offscreen QT_QPA_PLATFORMTHEME=none QML_DISABLE_DISK_CACHE=1 \
        "$binary" "$phase")
    [[ $output == *"phase=$phase"* ]]
    [[ $output == *'heading=Approve root command on Basement'* ]]
    [[ $output == *'route=Runs on Basement · User: ntw → root'* ]]
    [[ $output == *'requester=Requested through Main'* ]]
    [[ $output == *'seat=Approve on Laptop · Key 0407'* ]]
    [[ $output == *'expiry=Approval expires: 12:34 PM'* ]]
    [[ $output == *'requestId=0123456789abcdef0123456789abcdef'* ]]
    [[ $output == *'selectedKey=0407'* ]]
    [[ $output == *'inputAllowed=false'* ]]
    [[ $output == *'commandHeading=Preview command arguments'* ]]
    [[ $output == *'commandContainsLastArgument=true'* ]]
done
long_output=$(env -u DISPLAY -u WAYLAND_DISPLAY -u QML_IMPORT_PATH -u QML2_IMPORT_PATH \
    -u QT_PLUGIN_PATH -u QT_QPA_PLATFORM_PLUGIN_PATH \
    QT_QPA_PLATFORM=offscreen QT_QPA_PLATFORMTHEME=none QML_DISABLE_DISK_CACHE=1 \
    "$binary" approval --long)
[[ $long_output == *'commandContainsLastArgument=true'* ]]
length=$(sed -n 's/^commandLength=\([0-9]\+\)$/\1/p' <<<"$long_output")
((length > 8192 && length <= 16384))
hostile_output=$(env QT_QPA_PLATFORM=wayland QT_QPA_PLATFORMTHEME=gtk3 \
    DISPLAY=unreachable:99 WAYLAND_DISPLAY=unreachable \
    QML2_IMPORT_PATH=/tmp/untrusted-qml QT_PLUGIN_PATH=/tmp/untrusted-plugins \
    "$binary" touch)
[[ $hostile_output == *'phase=touch'* ]]
