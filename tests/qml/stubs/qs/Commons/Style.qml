pragma Singleton
import QtQuick
QtObject {
    property int cornerRadius: 8
    property int gapsOut: 16
    property QtObject spacing: QtObject { property int panelPadding: 16; property int controlHeight: 42 }
    property StubFont font: StubFont {}
    component StubFont: QtObject { property string menuFamily: "sans-serif"; property int body: 18; property int bodySmall: 14; property int iconLarge: 22 }
    function space(value) { return value }
}
