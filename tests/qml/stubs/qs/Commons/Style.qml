pragma Singleton
import QtQuick
QtObject {
    property int cornerRadius: 8
    property int gapsOut: 16
    component StubSpacing: QtObject { property int panelPadding: 16; property int controlHeight: 42 }
    property StubSpacing spacing: StubSpacing {}
    property StubFont font: StubFont {}
    component StubFont: QtObject { property string menuFamily: "sans-serif"; property int body: 18; property int bodySmall: 14; property int iconLarge: 22 }
    function space(value) { return value }
}
