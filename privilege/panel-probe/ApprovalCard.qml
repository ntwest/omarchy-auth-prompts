import QtQuick
import "PanelModel.js" as PanelModel

Item {
    id: root
    width: 540
    height: 620
    property bool interactive: false
    property string payloadJson: "{}"
    property string selectedDecision: ""
    property string submittedPin: ""
    readonly property var payload: JSON.parse(payloadJson)
    readonly property var details: PanelModel.rows(payload, interactive)
    readonly property bool allowInput: interactive && details !== null &&
                                       ["approval", "pin", "retry"].indexOf(phase) !== -1
    readonly property string phase: details ? details.phase : "failed"
    readonly property string heading: details ? details.heading : "Remote root approval unavailable"
    readonly property string routeLabel: details ? details.route : ""
    readonly property string requesterLabel: details ? details.requester : ""
    readonly property string seatLabel: details ? details.seat : ""
    readonly property string expiryLabel: details ? details.expiry : ""
    readonly property string requestId: details ? details.requestId : ""
    readonly property string selectedKey: details ? details.selectedKey : ""
    readonly property string command: details ? details.command : ""
    readonly property string commandHeading: interactive ? "Command arguments" :
                                                     "Preview command arguments"
    readonly property color accent: "#e6a23c"
    readonly property color background: "#17212b"
    readonly property color foreground: "#f3f5f7"
    readonly property int padding: 22
    function submitPin() {
        if (!allowInput || selectedDecision !== "" || pinInput.text.length === 0) return
        let entered = pinInput.text
        pinInput.text = ""
        submittedPin = entered
        selectedDecision = "pin"
    }

    function cancelApproval() {
        if (!interactive || details === null || selectedDecision !== "") return
        pinInput.text = ""
        submittedPin = ""
        selectedDecision = "cancel"
    }

    Component.onCompleted: {
        if (allowInput) pinInput.forceActiveFocus()
    }

    Rectangle {
        anchors.fill: parent
        radius: 12
        color: root.background
        border.color: root.accent
        border.width: 2

        Flickable {
            id: cardScroll
            anchors.fill: parent
            anchors.margins: root.padding
            clip: true
            contentWidth: width
            contentHeight: contentColumn.implicitHeight
            boundsBehavior: Flickable.StopAtBounds

            Column {
                id: contentColumn
                width: cardScroll.width
                spacing: 13

                Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: root.heading
                    color: root.foreground
                    font.pixelSize: 22
                    font.bold: true
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }
                Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: root.routeLabel
                    color: root.foreground
                    font.pixelSize: 15
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }
                Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: root.requesterLabel
                    color: root.foreground
                    font.pixelSize: 15
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }
                Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: root.commandHeading
                    color: root.foreground
                    font.pixelSize: 15
                    font.bold: true
                }
                Rectangle {
                    width: parent.width
                    height: Math.min(214, Math.max(96, commandText.implicitHeight + 16))
                    radius: 9
                    color: root.background
                    border.color: root.accent
                    border.width: 1
                    Flickable {
                        id: commandScroll
                        anchors.fill: parent
                        anchors.margins: 8
                        clip: true
                        contentWidth: width
                        contentHeight: commandText.implicitHeight
                        boundsBehavior: Flickable.StopAtBounds
                        Text {
                            id: commandText
                            width: commandScroll.width
                            textFormat: Text.PlainText
                            text: root.command
                            color: root.foreground
                            font.family: "monospace"
                            font.pixelSize: 14
                            wrapMode: Text.WrapAnywhere
                        }
                    }
                }
                Text {
                    width: parent.width
                    visible: commandScroll.contentHeight > commandScroll.height
                    textFormat: Text.PlainText
                    text: "Scroll to inspect the complete command"
                    color: root.foreground
                    opacity: 0.72
                    font.pixelSize: 14
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }
                Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: root.seatLabel
                    color: root.foreground
                    font.pixelSize: 17
                    font.bold: true
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }
                Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: root.details ? "Key fingerprint: " + root.details.keyFingerprint : ""
                    color: root.foreground
                    opacity: 0.72
                    font.pixelSize: 14
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }
                Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: root.expiryLabel
                    color: root.foreground
                    font.pixelSize: 14
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }
                Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: root.details ? "Request: " + root.requestId : ""
                    color: root.foreground
                    opacity: 0.72
                    font.family: "monospace"
                    font.pixelSize: 14
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }
                Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: {
                        switch (root.phase) {
                        case "touch": return "Touch the selected key to approve this root command"
                        case "queue": return "Waiting for the authentication queue"
                        case "wait": return "Waiting for the target result"
                        case "cancelled": return "Request cancelled"
                        case "failed": return "Approval failed"
                        case "retry": return "Enter the PIN again to approve this root command"
                        default: return "Enter PIN and approve this root command"
                        }
                    }
                    color: root.foreground
                    font.pixelSize: 15
                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                }
                Rectangle {
                    width: parent.width
                    height: 44
                    visible: ["approval", "pin", "retry"].indexOf(root.phase) !== -1
                    color: root.background
                    radius: 9
                    border.color: root.accent
                    border.width: 2
                    Text {
                        visible: !root.interactive
                        anchors.left: parent.left
                        anchors.leftMargin: 9
                        anchors.verticalCenter: parent.verticalCenter
                        textFormat: Text.PlainText
                        text: "Security key PIN"
                        color: root.foreground
                        opacity: 0.5
                        font.pixelSize: 17
                    }
                    TextInput {
                        id: pinInput
                        objectName: "pinInput"
                        visible: root.allowInput
                        anchors.fill: parent
                        anchors.leftMargin: 9
                        anchors.rightMargin: 9
                        verticalAlignment: TextInput.AlignVCenter
                        color: root.foreground
                        font.pixelSize: 17
                        echoMode: TextInput.Password
                        maximumLength: 1024
                        onAccepted: root.submitPin()
                        Keys.onEscapePressed: root.cancelApproval()
                    }
                }
                Row {
                    width: parent.width
                    spacing: 12
                    visible: root.allowInput
                    Rectangle {
                        width: (parent.width - 12) / 2
                        height: 44
                        radius: 9
                        color: root.accent
                        Text {
                            anchors.centerIn: parent
                            text: "Approve and continue"
                            textFormat: Text.PlainText
                            color: root.background
                            font.pixelSize: 15
                            font.bold: true
                        }
                        MouseArea {
                            anchors.fill: parent
                            onClicked: root.submitPin()
                        }
                    }
                    Rectangle {
                        width: (parent.width - 12) / 2
                        height: 44
                        radius: 9
                        color: root.background
                        border.color: root.accent
                        Text {
                            anchors.centerIn: parent
                            text: "Cancel"
                            textFormat: Text.PlainText
                            color: root.foreground
                            font.pixelSize: 15
                        }
                        MouseArea {
                            anchors.fill: parent
                            onClicked: root.cancelApproval()
                        }
                    }
                }
                Text {
                    width: parent.width
                    visible: !root.interactive
                    textFormat: Text.PlainText
                    text: "OFFSCREEN PROOF — no input accepted"
                    color: root.foreground
                    font.pixelSize: 14
                    font.bold: true
                }
            }
        }
    }
}
