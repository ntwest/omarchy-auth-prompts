pragma Singleton
import QtQuick
QtObject {
    property int cornerRadius: 8
    property QtObject spacing: QtObject { property int panelPadding: 16; property int controlHeight: 42 }
    property QtObject font: QtObject { property string menuFamily: "sans-serif"; property int body: 18; property int bodySmall: 14 }
    function space(value) { return value }
}
