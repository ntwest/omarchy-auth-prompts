pragma Singleton
import QtQuick
QtObject {
    property var shellValues: ({})
    property var userShellValues: ({})
    property string sshOverride: ""
    component StubPolkit: QtObject {
        property color border: "white"
        property color borderError: "red"
        property color scrim: "black"
        property color background: "#101315"
        property color text: "#e6e9eb"
        property color accent: "#e68e0d"
        property color textError: "#ee6666"
    }
    property StubPolkit polkit: StubPolkit {}
    function alpha(value, opacity) { return Qt.rgba(value.r, value.g, value.b, opacity) }
    function pick(key, fallback) {
        if (key === "ssh-askpass.accent" && sshOverride)
            return sshOverride
        return fallback
    }
}
