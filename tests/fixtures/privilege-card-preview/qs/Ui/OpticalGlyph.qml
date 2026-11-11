import QtQuick
Text {
    property string fontFamily: "sans-serif"
    property real fontSize: 24
    textFormat: Text.PlainText
    font.family: fontFamily
    font.pixelSize: fontSize
    horizontalAlignment: Text.AlignHCenter
    verticalAlignment: Text.AlignVCenter
}
