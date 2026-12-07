pragma Singleton
import QtQuick
QtObject {
    function surfaceSpec(section, key, color, width, alpha) { return ({color: color, width: width}) }
}
