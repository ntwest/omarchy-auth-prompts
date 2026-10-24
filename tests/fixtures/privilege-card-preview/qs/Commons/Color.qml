pragma Singleton
import QtQuick
QtObject {
    property QtObject polkit: QtObject { property color background: "#101315"; property color text: "#e6e9eb" }
    function pick(key, fallback) { return fallback }
}
